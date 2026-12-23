## Context

See proposal.md for the motivation, and `docs/audits/single_file_cryptainer_format.md` for the comparison of formats. This design follows section 4 of the audit, its decision of 2026-12-10 on files whose documents disagree, and the naming decision of 2026-12-11 (a product name for the single file, `.flightbox`).

Current state of the code this change touches:

- `CryptainerEncryptionPipeline` (`_encryption_pipeline.py`) opens `x.<suffix>.payload`, dumps the `STARTED` cryptainer as `x.<suffix>~` (unless `dump_initial_cryptainer=False`), streams the ciphertext, then dumps the `FINISHED` cryptainer and deletes the savegame. Both dumps hold the offloaded payload marker.
- Between the two dumps, `add_authentication_data_to_cryptainer()` changes only: `cryptainer_state`; the `payload_macs` of each payload cipher layer (`None` before); and, in each signature entry, the added keys `payload_digest_value` and `payload_signature_struct`. The second key stays absent when a signature could not be obtained (`ATTEMPT_SIGNING`, `SKIP_SIGNING`).
- `_filesystem.py` chooses the format from the file name, reads the whole cryptainer file, and reads the payload file into an inline `payload_ciphertext_struct`.
- `CryptainerStorage` has a `cryptainer_file_format` setting (`json` or `cbor`) and an `offload_payload_ciphertext` flag. It streams only when the flag is set and the cryptoconf is streamable.
- The decryptor creates its own `OperationReport` in `decrypt_payload()`, after validating the cryptainer (`_decryptor.py:413-416`). A caller cannot add entries before decryption. `add_entry()` logs at debug level only.
- The CLI `cryptainer validate` calls the module function `check_cryptainer_sanity()` on the loaded cryptainer, not the storage method (`cli.py:1016-1027`). `cryptainer summarize` loads the cryptainer with its ciphertext (`cli.py:1036`).
- The WA-CBOR decoder (`utilities/wacbor.py`) decodes one whole buffer, and refuses bytes left over after the top-level item. Its encoder is deterministic, and writes every NaN as `F9 7E 00`.

Constraints:

- Payloads are decrypted in memory, on large machines. Loading a ciphertext into memory is accepted. Listing and summarizing must not load it.
- Compatibility fixtures are frozen once committed.
- Two open changes touch the same area: `unify-flightbox-encryptor-apis` (adds `finalize_cryptainer()` to the pipeline, edits `flightbox_encryptor_specification.md`) and `move-bindings-and-reimplementations-to-ports` (moves the ports, edits paths in the same specification). This change is not independent of them: see D6 and the Migration Plan.

## Goals / Non-Goals

**Goals:**

- One format definition which other implementations can follow without reading the Python code.
- One meaning per file: every reader, given the same bytes, returns the same cryptainer, the same ciphertext and the same findings, or refuses.
- No change to the cryptainer structure, to its validation, to the flightbox core, nor to the decryption of a payload.
- A recording which is interrupted stays loadable, with its keys.
- Listing and summarizing a storage of big recordings without reading their ciphertext.

**Non-Goals:**

- Streamed decryption. Loading with the ciphertext still builds one byte string in memory.
- Authentication of the file as a whole. The format detects disagreement between its documents, not a consistent rewrite of all of them.
- Byte-identical streamed files. Chunk sizes of a streamed file follow the writes of the caller, so two recordings of the same cryptainer may differ. Files written in one call are deterministic (D8).
- Writing amendments. Readers accept them; the function which appends one comes with the feature which obtains late signatures.
- Writers in the other implementations (P3).

## Decisions

### D1. Grammar: one way to parse a file

```
file      = label head *chunk *document
label     = D9 D9 F8  DA 57 41 43 53  43 42 4F 52     ; 12 bytes
head      = document
chunk     = CBOR byte string of definite length       ; raw ciphertext
document  = CBOR map, decoded as a WA-CBOR document,
            payload_ciphertext_struct = offloaded marker,
            at most 16 MiB
```

- The first document after the chunks is the tail, the next ones are amendments. States are not part of the grammar: the consistency check (D3) reports a head which is not `STARTED`, or a later document which is not `FINISHED`, and the file is still read (P10).
- A reader tells items apart with their first byte: a byte string of definite length (`40` to `5B`) is a chunk, a map (`A0` to `BB`, or `BF` for an indefinite length, which WA-CBOR decoding accepts) is a document. Every other item is invalid, including `5F` (byte string of indefinite length) and the tag 55799 prefix `D9 D9 F7`, which a standalone WA-CBOR document may carry but which a writer never emits here. Since the kind of an item is known from its first byte, an item of another kind, or a chunk after the tail, is invalid even when the file cuts it: a cut chunk after the tail must not add ciphertext.
- Documents are decoded with the WA-CBOR decoding rules, unchanged. So a document with unsorted keys is accepted, as it is in a `.crypt.cbor` file.
- Any later layout takes another label tag (P11). Old readers then refuse it cleanly, instead of reading part of it.

Alternatives considered:

- Documents wrapped in byte strings with tag 24 ("encoded CBOR data item"). A reader could skip a document without decoding it. But documents and chunks would have the same major type, and need tags to be told apart. Refused: the bare map is simpler, and the reader has a CBOR decoder anyway.
- Skipping unknown item types, for forward compatibility. Refused: tolerance is what makes two readers see two different files (audit section 3.2).
- An optional head, for files written in one call. Refused: one grammar, and the head costs a few KB.

### D2. Label

The label follows RFC 9277 section 2.3: tag 55800 around a 4-byte tag around the byte string `BOR`. The tag is `0x57414353` (1463894867, ASCII `WACS`, for "Witness Angel Cryptainer Sequence"). The file therefore shows `WACSCBOR` in a hex dump. This tag sits in an unassigned range of the IANA "CBOR Tags" registry (checked on 2026-12-10 in `tags.csv`: 1463894561 to 1482048303). The range is first come, first served.

The tag is requested from IANA before the fixtures are generated, since fixtures are frozen and hold the label. A tag spelling the product name is an alternative (P2); with the media type `application/vnd.witnessangel.flightbox`, it would be registered at the same time.

2026-12-22, maintainer's decision (task 8.1): the IANA request is set aside for now, and the fixtures are generated without it, with the tag `0x57414353` above, which the committed fixtures make final. The tag stays unregistered, in a first come, first served range, until the request is sent.

### D3. Late fields and equality of documents

The late fields are defined by their path in the cryptainer structure, not by their name anywhere in the tree, since `cryptainer_metadata` is free-form and may hold any key:

```
cryptainer_state
payload_cipher_layers[*].payload_macs
payload_cipher_layers[*].payload_ciphertext_signatures[*].payload_digest_value
payload_cipher_layers[*].payload_ciphertext_signatures[*].payload_signature_struct
payload_cipher_layers[*].payload_signatures[*].<same two keys>          ; legacy name
payload_plaintext_signatures[*].payload_digest_value
payload_plaintext_signatures[*].payload_signature_struct
```

One private function resets them, in a copy: state `STARTED`, `payload_macs` to `None`, the two signature keys removed. It also sets the offloaded marker. From a `FINISHED` cryptainer, it gives the tree which the pipeline dumps as head. It is used by the one-call writer (D8), which `convert-format` also uses to pack, and by the consistency check.

Equality of two trees is the equality of their deterministic WA-CBOR encodings. This settles the cases where Python equality and CBOR disagree: two NaN are equal (the encoder writes one canonical NaN), and `1`, `1.0` and `True` are three different values. When the encodings differ, the check walks both trees to name the first top-level path which differs, for the finding. A document which cannot be encoded again counts as different.

The check, for each document after the first:

1. state: the first document must be `STARTED`, the others `FINISHED`;
2. reset forms equal;
3. between two `FINISHED` documents: `payload_macs` and `payload_digest_value` equal, and each `payload_signature_struct` of the earlier document present and equal in the later one.

Each failure is a finding; the check never raises. The reader does not validate documents against the cryptainer schema, as today's loader does not: validation stays a step of its own, made before decryption. So the reset and the check accept a document of any shape. A field which is absent, or which has another type than expected, is left as it is and compared as it is.

A task checks, on each generation of the compatibility corpus, that packing a cryptainer and loading the result gives no finding, including the generations using `payload_signatures`.

### D4. Reader: boundaries first, then meaning

```
open file -> read and compare the 12-byte label
loop:
    scan one item with the well-formedness rules (RFC 8949 appendix C)
        end of file at an item boundary -> stop
        item ends beyond end of file    -> cut item (D5), stop
    byte string, definite length  -> chunk: read its content (with ciphertext)
                                      or seek over it (without)
    map, at most 16 MiB           -> decode it as a WA-CBOR document
    anything else, or a decoding failure, or a chunk after a document
                                  -> invalid item (D5), stop
```

- Boundaries come from the well-formedness scan alone, before any WA-CBOR rule. So "cut" and "invalid" do not depend on the order in which a decoder checks things: a truncated map holding a duplicate key is cut for every reader, since the scan reaches the end of the file before the decoder sees the duplicate. The only WA-CBOR rule which the scan applies is the nesting limit of 64 levels, which the decoder would apply anyway: the initial byte of an array, a map or a tag nested deeper is an ill-formed byte, so that the scan of a 16 MiB map of nested arrays needs no more than about 130 frames.
- `wacbor.py` gets a private scan, `_scan_well_formed_item()`, which gives the end offset of the item at an offset, raises `WaCborTruncationError` when it needs bytes beyond the end, and asks for each byte range through a callback before reading it, so that the reader reads a document exactly, and nothing after it. A document is then decoded with `load_from_cbor_bytes()` on its bytes. The callback of the reader refuses ranges beyond 16 MiB from the start of a map, before checking the end of the file: a map which needs more is invalid, even when the file ends before. The header of a chunk is read without the scan.
- The reader returns one result object: the last complete document, the ciphertext or nothing, the number of documents, and the list of findings with their offsets and criticity. The filesystem loader turns it into the cryptainer dict which callers know: an inline `payload_ciphertext_struct` with the ciphertext, or no `payload_ciphertext_struct` key when the ciphertext is not asked.
- Every document is decoded and checked, not only the last one. Documents are small (they hold the marker, not the ciphertext).

Alternative considered: reading the whole file into memory, then decoding. Refused: listing and summarizing would read gigabytes.

### D5. Outcomes when reading

| Case | Outcome |
|---|---|
| Label missing or other; first item after the label not a complete, valid document | refused, with an error giving the offset, no partial result |
| Invalid item after the head | loaded with what precedes it; one error finding giving its offset; the rest of the file is not read |
| Last item cut by the end of the file | loaded; the bytes of a cut chunk count as ciphertext, a cut document is ignored; one warning finding |
| Documents which disagree (D3), including states | loaded, with the last complete document; one error finding per failure |
| `STARTED` cryptainer under a name without `~` | loaded; one warning finding |

Stopping at the first invalid item, rather than refusing the file, keeps a damaged recording loadable with its keys, which is what the format is for (P8). Refusing only a bad label or head keeps one rule: no cryptainer, no result.

Findings travel in three ways:

- Logging: the loader logs each finding at error or warning level, always. `add_entry()` only logs at debug level, so the loader does not rely on it.
- Operation report: an optional `operation_report` argument is added to `load_cryptainer_from_filesystem()`, `ReadonlyCryptainerStorage.load_cryptainer_from_storage()`, `CryptainerDecryptor.decrypt_payload()` and `decrypt_payload_from_cryptainer()`. The loader adds its findings to the report given; the decryptor adds its entries to the report given, and returns it, instead of creating one. `decrypt_cryptainer_from_storage()` and the CLI `cryptainer decrypt` create one report and give it to both calls. Entries get a new type, `FLIGHTBOX_FILE_ERROR` (name to confirm), with the criticity of the finding.
- Validation: the storage method `check_cryptainer_sanity()` loads with a report and raises a `ValidationError` naming the first error finding. The CLI `cryptainer validate` does the same: it loads the file with a report, fails on an error finding, then calls the module function as today. The module function `check_cryptainer_sanity()` is unchanged: it receives a tree and knows nothing of files.

An unfinished file still fails decryption as today, since the decryptor refuses `STARTED` cryptainers.

Alternatives considered:

- A `dict` subclass carrying the findings. Refused: a copy of the dict (`dict(cryptainer)`, schema validation) loses them without notice.
- A reserved key inside the cryptainer dict. Refused: it fails the schema validation, and could be written back into a file.
- A check made by the decryptor. Refused: the decryptor receives a tree, and does not know the file.
- Refusing every damaged file. Refused (P8): a recording damaged after its head would lose its keys.

### D6. Streamed writing in the pipeline

`CryptainerEncryptionPipeline` chooses its output from the file name. For a flightbox file:

```
__init__   build the STARTED cryptainer, serialize the head       (nothing on disk yet)
           open x.flightbox~ ("wb")
           write label + head, flush, fsync
           give the cipher pipeline a framing stream
encrypt    each write() of the cipher pipeline -> one chunk (header + bytes), flush
finalize   cipher pipeline finalized, authentication data added
           write the tail, flush, fsync, close
           os.replace(x.flightbox~, x.flightbox)
failure    close; keep x.flightbox~ if dump_initial_cryptainer, else delete it
```

- The head is serialized before the file is opened, so a cryptainer which cannot be serialized creates no file, as today.
- One `write()` gives one chunk, and empty writes give none. Nothing is buffered to make bigger chunks: what the cipher has produced is given to the operating system at once.
- `dump_initial_cryptainer` keeps a meaning. The head is always written, since it is part of the file. The flag says whether a failed recording is kept for recovery. The one-call helper `encrypt_payload_and_stream_cryptainer_to_filesystem()` passes `False`, and leaves nothing behind on failure, as today.
- An existing `x.flightbox` is only replaced by the final rename. Today's two-file pipeline truncates the payload of an existing cryptainer as soon as it starts.
- Whichever of this change and `unify-flightbox-encryptor-apis` lands second makes `finalize()` and `finalize_cryptainer()` both end a flightbox file, with a test for each name.

### D7. Durability

- `flush()` after the head and after each chunk: the bytes survive a crash of the process.
- `fsync()` after the head, and after the tail before the rename: the keys, then the finished file, survive a power cut.
- No `fsync()` per chunk. On an SD card it costs milliseconds each, and a recording loses at most what the operating system had not written yet. This is what the two-file layout does today, without any `fsync()`.

A setting for a periodic `fsync()`, and a directory `fsync()` after the rename, are left for later (P7).

### D8. Writing in one call

`dump_cryptainer_to_filesystem()` given a `.flightbox` path writes: the label, the head built by D3, the ciphertext in chunks of `DEFAULT_DATA_CHUNK_SIZE` (1 MiB, the last one shorter, none for an empty ciphertext), and the cryptainer itself as tail. The output is a function of the cryptainer only, so two dumps give the same bytes, and `convert-format` packing gives these bytes too.

- The file is written as `x.flightbox~`, then renamed, as the pipeline does. A failure deletes the temporary file, and leaves an existing `x.flightbox` untouched.
- Only `FINISHED` cryptainers are accepted. A `STARTED` cryptainer would give a file whose head is the only document, which the pipeline writes but which no caller has a reason to write in one call; refusing it keeps the one-call output always finished.
- The `offload_payload_ciphertext` argument has no effect: the ciphertext is always in chunks. The cryptainer must hold an inline ciphertext.

### D9. Names, constants and settings

- `_base.py`: `FLIGHTBOX_FILE_SUFFIX = ".flightbox"`, added to `CRYPTAINER_SUFFIXES`; a format value `"flightbox"` known by `get_cryptainer_suffix()` and `get_cryptainer_file_format_from_filename()`.
- Special cases of the suffix, which has no `.crypt` part:
  - stripping (`encrypt -o`, default output name of `cryptainer decrypt`, `split_cryptainer_suffix()`): `video.mp4.flightbox` gives `video.mp4`;
  - matching in any letter case, and the lowercase normalization of typed names;
  - temporary name: `x.flightbox~`; no payload file, and a stray `x.flightbox.payload` is neither listed, counted nor deleted;
  - `convert-format` derives `x.crypt.cbor` from `x.flightbox`, and `x.flightbox` only from an explicit `-o`.
- `DocumentFormat` keeps its two values: a flightbox file is not a document. `detect_document_format()` and document reading refuse a `.flightbox` name, and content starting with the flightbox label (even when a format is given explicitly), with an error naming a flightbox file.
- `document_utils.RECOGNIZED_EXTENSIONS` gets `.flightbox`.
- `CryptainerStorage(cryptainer_file_format="flightbox")`: streams when the cryptoconf is streamable, whatever `offload_payload_ciphertext`; writes in one call otherwise; its default `key_ciphertext_format` is `cbor`.
- `list_cryptainer_properties(with_offloaded=True)` gives `offloaded: False` for a flightbox file: it has no payload file.
- Prose: "flightbox file" names the format everywhere, since "flightbox" alone also names the CLI, the encryptor family and the device profiles.

### D10. convert-format

- Unpacking: only a finished flightbox file without any finding. Converting another one would write files which hide the finding. The document file is the bytes of the last document, re-encoded in the target format; the payload file receives the chunks, copied block by block.
- Packing: only a valid `FINISHED` cryptainer document, inline or offloaded. It is validated with the cryptainer validation, since its fields are read to build the head; this differs from document conversion, which validates nothing. The output is the one of D8, written by streaming the source payload file into chunks, so the ciphertext is never held in memory.
- Targets are written through the helpers which `convert-format` already uses to create files exclusively and to replace them, and no target is left after a failure.

### D11. Fixtures

A generation `2026_flightbox_files`, produced by the generation tooling:

- genuine files: streamed in several chunks (with signatures and metadata), written in one call (with its two-file equivalent), empty payload with a stream cipher;
- synthesized files, made by editing or cutting genuine ones, with a provenance saying so: amended (the library writes no amendment), unfinished, inconsistent, damaged, refused.

The cryptainer sidecar schema gets the fields needed: expected state, expected load findings, expected rejection, equivalent asset. `decryption_scenarios` becomes optional, for unfinished and refused fixtures.

### Decisions confirmed

All these choices are decided (P1 on 2026-12-11, P2, P3, P8 and P9 on 2026-12-13, the others on 2026-12-17, when implementation started with the provisional choices). The alternatives are kept for the record.

| # | Choice made here | Alternatives |
|---|---|---|
| P1 | Decided on 2026-12-11: `<basename>.flightbox`, format value `flightbox`; documents keep `.crypt.json` and `.crypt.cbor`. | (`.crypt.cborseq`, `.wacrypt`, `.wacs`, `.wabox` were weighed.) |
| P2 | Decided on 2026-12-13: Label tag `0x57414353` (`WACS`), registered with IANA, with the media type `application/vnd.witnessangel.flightbox` requested later. | A tag spelling the product name (for example `FLBX`, `0x464C4258`, if unassigned); no registration (the range is first come, first served, so an unregistered tag can be taken by someone else). |
| P3 | Decided on 2026-12-13: CPython only. The format specification holds the writer contract (what a port must expose to stream a flightbox file), and a getter of the `STARTED` document is proposed to `unify-flightbox-encryptor-apis`. Ports follow, one change each: Rust together with TypeScript, Java and Swift (built on it), then Go, then C. No MicroPython writer is planned (reviewer's recommendation). | Rust in this change; all ports in this change. |
| P4 | Decided on 2026-12-17: `encrypt --bundle` has no effect with `--format flightbox` (the result is one file, which is what the flag asks for). | A usage error, since `--bundle` means an inline ciphertext for the other formats. |
| P5 | Decided on 2026-12-17: Amendments are read from the first version, but not written. | Readers refuse a second `FINISHED` document until a feature needs amendments; accepting them later would then need a new label tag. Or an append function in this change. |
| P6 | Decided on 2026-12-17: `convert-format` packs and unpacks. | Two dedicated commands under `cryptainer`; or conversion in a later change. |
| P7 | Decided on 2026-12-17: `fsync()` after the head and after the tail only (D7). | `fsync()` per chunk; a periodic `fsync()` setting; no `fsync()` at all, as today. |
| P8 | Decided on 2026-12-13: Reading stops at the first invalid item after the head, keeps what precedes it, and reports an error. | Refusing the whole file; skipping invalid items and reading on (two readers would then disagree on where the file ends). |
| P9 | Decided on 2026-12-13: A `STARTED` cryptainer under a final name loads with a warning. | An error finding, which would make `cryptainer validate` fail on such files. |
| P10 | Decided on 2026-12-17: State errors (head not `STARTED`, later document not `FINISHED`) are reported, and the file is read, following the decision of audit section 4.5. | Refusing them as grammar errors. |
| P11 | Decided on 2026-12-17: Any later layout (checkpoints, footer, several payloads, Extended JSON documents) takes a new label tag. | Optional trailing items which old readers skip, against the one-meaning goal. |

## Risks / Trade-offs

- [A file cut exactly at an item boundary gives no "cut item" warning.] → A cut just after the head or a chunk loads as a legitimate `STARTED` cryptainer, which a truncated copy of a finished recording now also is. Under a final name, it gives the warning of P9. The format cannot prove that a file is complete; the chain of custody of the file (its hash) is what protects against this, and checkpoint records (audit section 6) are the long-term answer, under a new label tag.
- [A consistent rewrite of all documents is not detected.] → The check compares documents, it does not authenticate them. The fields authenticated by a MAC, a key struct copy or a signature keep these protections; the others are no more protected than in the two-file layout.
- [Anyone who can write to the file can append an amendment.] → The check only lets it add signature structs. A forged one fails signature verification, which reports a `SIGNATURE_ERROR` as today.
- [Another reader may skip the check, or use the head.] → The check and the "last complete document" rule are normative, with test vectors for each failure.
- [Files with small chunks are slow to scan: 10 GiB in 4 KiB chunks is 2.6 million headers.] → One seek each, no ciphertext read. A footer which locates the last document would be a new layout (P11).
- [Storages shared with wacryptolib 0.12 or older: these versions do not list `.flightbox` files.] → Stated in the CHANGELOG. Unpacking does not help an older reader: released versions cannot decrypt any cryptainer written by the current version, whose `payload_signatures` field was renamed before this change (checked with 0.11 and 0.12 on 2026-12-22, task 9.3); they list such a storage without error and ignore its flightbox files.
- [A leftover `x.flightbox~` blocks `flightbox encrypt` of the same basename.] → Intended: this file is a recording which can be recovered. `--force` overwrites it.
- [The rename at finalization is not made durable by a directory `fsync()`.] → After a power cut, the file may reappear under its temporary name. It then loads as a `FINISHED` cryptainer, since the state comes from the content.
- [The tag could be registered by someone else before us.] → Request it before generating the fixtures. Until a release writes the format, changing the tag is a constant and a new fixture generation.
- [The pipeline gets a second output mode.] → Both modes share the cipher pipeline and the authentication step. Tests run every pipeline scenario (failure, abort, double finalization) in both modes.
- ["flightbox" names several things.] → Docs and messages say "flightbox file" for the format; the CLI keeps its name.

## Migration Plan

The change is additive. No existing file, default or call changes behaviour.

1. Format specification and test vectors, then reader and writer.
2. Filesystem functions, pipeline, storage and decryptor report.
3. CLI, then `convert-format`.
4. Fixtures, once the label tag is final.

Ordering with the open changes: if `move-bindings-and-reimplementations-to-ports` lands first, the pointers to the encryptor specification are written with its new paths. If `unify-flightbox-encryptor-apis` lands first, task 4.1 covers `finalize_cryptainer()`; otherwise that change adds it to the flightbox file output. Both edit `flightbox_encryptor_specification.md`, so the second one to land merges the edits.

State checked on 2026-12-17 (task 0.3): `move-bindings-and-reimplementations-to-ports` is applied and archived; it moved no file under `docs/`, so the paths of tasks 1.3 and 4.1 are unchanged. `unify-flightbox-encryptor-apis` is not applied (no `finalize_cryptainer()` in `src/`), so this change makes `finalize()` end a flightbox file, and that change adds `finalize_cryptainer()` to the flightbox file output.

Rollback: stop writing the format. Files already written are unpacked with `convert-format` into the two-file layout, which the current version reads without this change (the released versions don't, see the risk above).

## Open Questions

These can be answered after this change, without changing its specs:

- The function which appends an amendment, with the feature which obtains late signatures.
- A setting for a periodic `fsync()` during a recording, and a directory `fsync()` after the rename.
- Checkpoint records for partial recordings, and whether they come with segmented AEAD.
- A `file(1)` magic entry, and the registration of the media type.
- Whether storages, sensors and the CLI should one day write flightbox files by default.
- A command which recovers a `~` file, or promotes a damaged file.
