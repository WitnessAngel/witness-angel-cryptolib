# Flightbox file format: specification

Status: normative specification of flightbox files, written 2026-12-18.

A flightbox file (`<basename>.flightbox`) is a single append-only file which holds a cryptainer and its payload
ciphertext. It is the third layout of a cryptainer on disk, next to the document file with its offloaded payload file
(`<basename>.crypt.cbor` and `<basename>.crypt.cbor.payload`, or their Extended JSON forms), and the document file
holding its ciphertext inline. Its bytes are only ever appended while a recording is streamed, so that a recording
interrupted by a crash or a power cut keeps its wrapped keys and the ciphertext written so far. This document lets
other implementations write and read flightbox files exactly like wacryptolib, and makes every reader give each file
the same meaning.

Sources of truth (in this repository):

| Topic | File |
|---|---|
| Reader, one-call writer, consistency check | `src/wacryptolib/cryptainer/_flightbox_file.py` |
| Streamed writer | `src/wacryptolib/cryptainer/_encryption_pipeline.py` |
| Well-formedness scan | `_scan_well_formed_item()` in `src/wacryptolib/utilities/wacbor.py` |
| Document format of the cryptainers | `docs/specifications/wa_cbor_document_format.md` (WA-CBOR) |
| Tests of the test vectors of section 12 | `tests/test_wacryptolib_flightbox_file.py` |

The key words MUST, MUST NOT, SHOULD and MAY are used in the RFC 2119 sense. Offsets are counted in bytes from the
start of the file. "Document" means a cryptainer document, as defined below; "item" means a CBOR data item.

## 1. Layout

A flightbox file is a CBOR sequence (RFC 8742) made, in this order, of:

1. the label (section 2);
2. one document, the head, written when the recording starts;
3. zero or more chunks, holding the payload ciphertext;
4. zero or more documents: the first one is the tail, written when the recording is finalized, and the next ones are
   amendments.

The payload ciphertext of the cryptainer is the concatenation of the contents of the chunks, in file order.

```
offset 0      12                                                 end
       +------+-------------+-------+-------+-----+-------------+-----------------+
       |label | head        | chunk | chunk | ... | tail        | amendment(s)    |
       |      | (STARTED)   |       |       |     | (FINISHED)  | (FINISHED)      |
       +------+-------------+-------+-------+-----+-------------+-----------------+
                written       appended as the       written at    optional, never
                first         cipher produces       finalization  written by wacryptolib
```

Item grammar, each item being a single CBOR data item (RFC 8949):

```
file      = label head *chunk *document
label     = D9 D9 F8 DA 57 41 43 53 43 42 4F 52   ; 12 bytes, section 2
head      = document
chunk     = byte string of definite length         ; major type 2, raw ciphertext bytes
document  = map                                    ; major type 5, a WA-CBOR document, section 3
```

States are not part of the grammar: a head which is not `STARTED`, or a later document which is not `FINISHED`, is
read, and reported by the consistency check (section 8).

## 2. Label

A flightbox file MUST start with the 12 bytes `D9 D9 F8 DA 57 41 43 53 43 42 4F 52`. They are the CBOR sequence
label of RFC 9277 (section 2.3): tag 55800, around the tag 1463894867 (`0x57414353`, ASCII `WACS`, for "Witness
Angel Cryptainer Sequence"), around the byte string `BOR`. A hex dump thus shows `WACSCBOR`. The label appears once,
at offset 0, and the head starts at offset 12.

The label identifies this layout and its version: a later layout which current readers cannot read correctly
(checkpoints, a footer, several payloads, Extended JSON documents...) MUST use another tag, so that current readers
refuse it cleanly instead of reading part of it (section 10).

## 3. Documents

Each document MUST be a WA-CBOR document (see the WA-CBOR specification) whose top-level item is a cryptainer map,
with:

- `payload_ciphertext_struct` equal to the offloaded payload marker, the map `{"ciphertext_location": "offloaded"}`;
- an encoded size of at most 16 MiB (16777216 bytes).

Writers MUST give the state `STARTED` to the head, and the state `FINISHED` to the tail and to amendments, in the
`cryptainer_state` field. Writers MUST use the deterministic WA-CBOR encoding, as for a `.crypt.cbor` file, and MUST
NOT wrap a document in tag 55799.

The head is the cryptainer as it stands before any ciphertext: it holds the wrapped key (`key_ciphertext`) of each
payload cipher layer, and its late fields have their initial values (section 7). So a recording whose tail was
never written still holds everything needed to decrypt the ciphertext written so far, once the integrity data is
given up.

## 4. Chunks

Each chunk MUST be a CBOR byte string of definite length (initial byte `40` to `5B`), holding raw ciphertext bytes.
Writers MUST write the length in its shortest form, and MUST NOT write empty chunks. For example, a chunk of 1000
bytes is the 3 bytes `59 03 E8` followed by these 1000 bytes, unchanged.

Chunk boundaries carry no meaning. Readers MUST return the same ciphertext whatever the chunking, and MUST accept
empty chunks and lengths which are not in their shortest form.

## 5. Rules for writers

### 5.1 Streamed writing

A writer which streams a recording MUST only append to the file:

1. before accepting any ciphertext, write the label and the head, then ask the operating system to commit the file
   to the storage device (`fsync()` or its equivalent);
2. write each piece of ciphertext as one chunk, as soon as the cipher has produced it (empty pieces give no chunk),
   and hand it to the operating system (`flush()`); no commit to the storage device is required per chunk;
3. at finalization, once the cipher is finalized and the integrity data (MAC tags, digests, signatures) is known,
   write the tail, then ask for a commit of the file to the storage device.

It MUST NOT seek back, nor rewrite bytes already written, and MUST NOT need the whole ciphertext in memory: each
content of the file read during the recording is a prefix of the next one.

The file MUST be written under its final name followed by `~` (e.g. `video.mp4.flightbox~`), and renamed to its final
name (`video.mp4.flightbox`) only after the commit of the tail. An existing file of the final name is replaced by
this rename only. When the writing fails or is aborted, no file is left under the final name, and an existing file of
that name is left untouched; the temporary file is kept, as a loadable unfinished cryptainer, when the caller asked to
keep a recovery copy, and deleted otherwise. A failure before the commit of the head always deletes the temporary file,
which then holds no loadable cryptainer.

The head SHOULD be encoded before the file is created, so that a cryptainer which cannot be encoded creates no file.

### 5.2 Writing in one call

A `FINISHED` cryptainer whose ciphertext is known in full is written in one call as:

1. the label;
2. the head: the cryptainer with its late fields reset (section 7), that is with the state `STARTED`, `payload_macs`
   set to null in each payload cipher layer, no `payload_digest_value` nor `payload_signature_struct` in any
   signature entry, and the offloaded payload marker;
3. the ciphertext in chunks of 1 MiB (1048576 bytes), the last one shorter, and no chunk for an empty ciphertext;
4. the tail: the cryptainer itself, with the offloaded payload marker.

The output is a function of the cryptainer only: two writings give the same bytes, and the head and tail are those
which a streamed writing of this cryptainer gives. The file MUST be written under its final name followed by `~`,
then renamed; a failure deletes the temporary file, and leaves an existing file of the final name untouched. A
`STARTED` cryptainer MUST be refused, without creating any file.

### 5.3 Amendments

An amendment is a later `FINISHED` document, appended after the tail, which may only add `payload_signature_struct`
fields which were missing (section 8). Readers accept amendments; wacryptolib does not write any yet.

## 6. Rules for readers

### 6.1 Recognition

A file is read as a flightbox file when its name, without a trailing temporary `~`, ends with `.flightbox` in any
letter case, or when its name has no recognized extension (`.crypt.json`, `.crypt.cbor`, `.flightbox`, `.crypt`,
`.json`, `.cbor`, in any letter case) and its content starts with the label. A file named as a flightbox file which
does not start with the label MUST be refused, with an error naming the file. A flightbox file is not a document:
document readers MUST refuse it, by its name or by its label (WA-CBOR specification, section 8).

### 6.2 Item boundaries

A reader MUST find where each item ends from the CBOR well-formedness rules alone (RFC 8949, appendix C), examining
its bytes in order, before applying any WA-CBOR or cryptainer rule to it. An item which needs bytes beyond the end of
the file, before any ill-formed byte, is a cut item. Any other item is a complete item, valid or invalid, an
ill-formed item being invalid. So a file which ends inside a map already holding the same key twice ends with a cut
item, for every reader, although the WA-CBOR decoding rules would refuse the map if it were complete.

Nesting is bounded by the same limit as in WA-CBOR documents (WA-CBOR specification, section 3), so that finding the
end of an item needs bounded memory. For this scan, the initial byte of an array or a map nested more than 64 levels
deep (the item having depth 1, and an array or a map which is the content of a tag not counting, like the array of a
decimal fraction), or of a tag nested more than 64 levels deep in tags, is an ill-formed byte: the WA-CBOR decoding
rules would refuse such an item anyway. So a file which ends inside a map, after the initial byte of an array nested
65 levels deep, ends with an invalid item; it ends with a cut item when it ends before that byte.

The kind of an item is known from its first byte: a byte string of definite length (`40` to `5B`) is a chunk, and a
map (`A0` to `BB`, or `BF`) is a document. Every other first byte gives an invalid item, including `5C` to `5F` (byte
string with reserved additional information or of indefinite length) and the tag 55799 prefix `D9 D9 F7`.

### 6.3 Refused files

A reader MUST refuse, with an error giving the offset and without any partial result, a file:

- which does not start with the label (including the label of RFC 9277 with another tag);
- whose first item after the label is not a complete document: no item at all, a chunk, an item of another kind, or a
  cut document;
- whose head is ill-formed, longer than 16 MiB, refused by the WA-CBOR decoding rules, or without the offloaded payload
  marker.

### 6.4 Invalid items

After the head, a reader MUST stop at the first invalid item, keep what precedes it, and report an error finding
giving its offset. The rest of the file is not read. Invalid items are:

- known from their first byte, whether complete or cut: an item which is neither a definite-length byte string nor a
  map, and a chunk after a later document (a chunk after the tail);
- a map which needs more than 16 MiB, whether complete or cut: a reader MUST refuse to read more than 16 MiB from the
  start of a map before it checks the end of the file;
- a complete map which is ill-formed, which is refused by the WA-CBOR decoding rules, or whose
  `payload_ciphertext_struct` is not the offloaded payload marker.

### 6.5 Cut items

When the last item of a file is a cut item which is not invalid, the reader MUST report it as a warning finding giving
its offset. The bytes present of a cut chunk (after its complete header) belong to the ciphertext; a chunk cut inside
its header adds no byte; a cut document is ignored. Such files come from a write interrupted by a crash or a power
cut, and stay loadable.

A file cut exactly at an item boundary gives no warning of this kind: a finished file cut right after its last chunk
reads as a legitimate unfinished recording. The format cannot prove that a file is complete; the chain of custody of
the file (e.g. its hash) protects against such truncations.

### 6.6 The cryptainer of the file

The cryptainer of a flightbox file is its last complete document, with the ciphertext of the chunks read. No
operation may use an earlier document as the cryptainer, including listing, summarizing and metadata extraction. Its
state is the state of that document, whatever the name of the file: a file holding a head and chunks, but no tail,
is a cryptainer in state `STARTED` with the ciphertext of these chunks.

When a file whose name does not end with `~` gives a cryptainer in state `STARTED`, the reader MUST report a warning
finding (at the offset of that document) stating that the cryptainer is unfinished although its file has a final
name.

### 6.7 Reading without the ciphertext

A reader MAY read a flightbox file without its payload ciphertext, e.g. to list or summarize it. It then reads the
label, the documents and the chunk headers, seeks over the contents of the chunks, and returns the same document and
the same findings as when reading the ciphertext.

### 6.8 Findings

Every finding has a criticity, an offset and a message. Findings are listed in the order of their offsets. For one
document, the consistency failures come first, in this order: the state failure, the difference failure, the
failures on MAC tags and digests, then those on signature structs, each group sorted by path (in code point order);
the warning about an unfinished cryptainer under a final name comes last:

| Finding | Criticity | Offset |
|---|---|---|
| Invalid item (section 6.4) | error | start of the item |
| Cut item (section 6.5) | warning | start of the item |
| Consistency failure (section 8) | error | start of the document checked |
| Unfinished cryptainer under a final name (section 6.6) | warning | start of the last complete document |

wacryptolib logs every finding when a file is loaded (at error or warning level), adds them to the operation report
of a decryption (entries of type `FLIGHTBOX_FILE_ERROR`, before the entries of the decryption, which still uses the
last complete document), and fails the validation of a file which has an error finding.

## 7. Late fields

The late fields of a cryptainer are those which get their value at finalization. They are identified by their path
in the cryptainer structure, not by their name, since `cryptainer_metadata` is free-form and may hold keys of the same
names:

```
cryptainer_state
payload_cipher_layers[*].payload_macs
payload_cipher_layers[*].payload_ciphertext_signatures[*].payload_digest_value
payload_cipher_layers[*].payload_ciphertext_signatures[*].payload_signature_struct
payload_cipher_layers[*].payload_signatures[*].payload_digest_value          ; legacy name of the list
payload_cipher_layers[*].payload_signatures[*].payload_signature_struct      ; legacy name of the list
payload_plaintext_signatures[*].payload_digest_value
payload_plaintext_signatures[*].payload_signature_struct
```

Resetting the late fields, for a head, sets the state to `STARTED`, `payload_macs` to null, and removes the two
signature keys; removing them, for the consistency check, removes all of them. Values of unexpected shapes (a missing
list, an entry which is not a map...) are left as they are.

## 8. Consistency check

The reader MUST check the documents read, in file order:

1. the first document MUST have the state `STARTED`, and the others the state `FINISHED`;
2. each document after the first MUST equal the previous one once the late fields are removed from both;
3. between two `FINISHED` documents, every `payload_macs` and `payload_digest_value` MUST be equal in both (a
   missing field counting as a value), and every `payload_signature_struct` of the earlier document MUST be present
   and equal in the later one. The only difference permitted is the addition of `payload_signature_struct` fields
   which were missing.

Two trees are equal when their deterministic WA-CBOR encodings are identical. So two NaN are equal, while `1`, `1.0`
and `true` are three different values; a value which cannot be encoded is different from everything. Each failure is
an error finding naming the first path which differs, map keys being examined in sorted order (e.g.
`cryptainer_metadata.a`, or `payload_cipher_layers[0].key_ciphertext`). A document failing the check is still read: the cryptainer is the last
complete document, whatever the findings. The check MUST NOT fail on documents of unexpected shapes: the reader does
not validate documents against the cryptainer schema, which stays a step of its own.

The check compares documents; it does not authenticate them. A consistent rewrite of all documents is not detected,
and anyone who can write to the file can append an amendment, which may only add signature structs: a forged one
fails signature verification at decryption.

## 9. Relation to the two-file layout

The tail of a finished flightbox file, saved alone, is a valid `.crypt.cbor` cryptainer document with an offloaded
payload, and the contents of its chunks are its payload file. Conversely, writing a `FINISHED` two-file cryptainer in
one call (section 5.2) gives a flightbox file whose tail is the bytes of its document, re-encoded in deterministic
WA-CBOR. The `flightbox convert-format` command converts between both layouts (unpacking `x.flightbox` gives
`x.crypt.cbor` and `x.crypt.cbor.payload`), refusing to unpack an unfinished file or a file with findings.

Versions of wacryptolib which predate flightbox files do not list `.flightbox` files, and cannot read them; unpacking
a file makes it readable by the versions which read the two-file layout of its document format.

## 10. Versioning

The label tag is the version of the layout. This specification defines the only layout of the tag `0x57414353`:
readers MUST NOT skip unknown items, and any later layout takes a new tag. The documents themselves follow the
evolution of the cryptainer format, as `.crypt.cbor` files do.

## 11. Writers in other implementations

wacryptolib (CPython) is the only implementation writing flightbox files for now; the other implementations of the
flightbox encryptor (listed in `ports/README.md`) will get a writer in later changes. To stream a flightbox
file, an encryptor of another implementation MUST expose, or let its caller obtain:

- the `STARTED` cryptainer document, encoded in deterministic WA-CBOR, before any ciphertext is produced (it holds the
  wrapped keys, which must be on the storage device before the first chunk);
- each piece of ciphertext as it is produced, so that it is written as one chunk;
- the `FINISHED` cryptainer document, encoded in deterministic WA-CBOR, at finalization.

The writer then applies section 5.1: label, head and commit; chunks; tail, commit and rename. The head MUST equal the
`STARTED` document which section 5.2 derives from the tail (resetting its late fields), so that the consistency check
of section 8 gives no finding. A writer MAY implement neither reading, nor the one-call writing, nor amendments.

## 12. Test vectors

The machine-readable block below holds test vectors, checked by wacryptolib's test suite. Their documents are
minimal (state, payload marker, metadata, one payload cipher layer with one signature entry), since readers don't
validate documents against the cryptainer schema; they are not decryptable cryptainers.

Each vector gives the bytes of a file in hexadecimal (`file_hex`), the name under which it is read (`filename`,
which matters for the temporary suffix `~`), and its expected outcome:

- `"outcome": "loaded"`: readers MUST return as cryptainer the document starting at `document_offset`, in state
  `cryptainer_state`, with the ciphertext `ciphertext_hex`, and exactly the `findings` listed, in this order, each with
  its criticity, its offset, and a fragment of its message as written by wacryptolib. When `one_call_writer` is true,
  writing this cryptainer and ciphertext in one call (section 5.2) MUST give exactly `file_hex`.
- `"outcome": "refused"`: readers MUST refuse the file; `reason` is a fragment of the error message of wacryptolib.

The vectors cover: valid files (`finished`, `finished_two_chunks`, `empty_payload`, `empty_and_non_shortest_chunks`,
`amended`, `unfinished`); cut files (`tail_cut_off`, `cut_in_chunk_header`, `cut_in_chunk`, `cut_in_tail`,
`cut_map_with_duplicate_key`); invalid items (`invalid_item_array`, `invalid_item_text_string`,
`invalid_item_indefinite_chunk`, `invalid_item_reserved_chunk_header`, `chunk_after_tail`, `document_too_long`,
`ill_formed_document`, `document_too_deep`, `document_with_duplicate_key`, `amendment_with_inline_ciphertext`); consistency failures
(`metadata_differs`, `nan_in_metadata`, `integer_against_float`, `two_started_documents`, `head_finished`,
`late_field_name_in_metadata`, `key_ciphertext_differs`, `amendment_replaces_signature`,
`amendment_removes_signature`, `amendment_changes_macs`, `legacy_signature_list_amendment`); and refusals
(`document_file`, `other_label_tag`, `label_only`, `chunk_before_head`, `cut_in_head`, `head_too_long`,
`head_ill_formed`, `head_with_duplicate_key`, `head_without_marker`, `head_is_an_array`).

```json flightbox-file-test-vectors
[
  {"name": "finished", "description": "Label, head, one chunk, tail: as written in one call", "filename": "x.flightbox", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656446c1c2c3c4c5c6a470637279707461696e65725f73746174656846494e495348454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373a163746167420a0b6e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a2747061796c6f61645f6469676573745f76616c756542d1d278187061796c6f61645f7369676e61747572655f737472756374a16f7369676e61747572655f76616c756542515278197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f61646564", "outcome": "loaded", "document_offset": 213, "cryptainer_state": "FINISHED", "ciphertext_hex": "c1c2c3c4c5c6", "findings": [], "one_call_writer": true},
  {"name": "finished_two_chunks", "description": "Same documents, with the ciphertext in two chunks, as a streamed recording", "filename": "x.flightbox", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656444c1c2c3c442c5c6a470637279707461696e65725f73746174656846494e495348454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373a163746167420a0b6e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a2747061796c6f61645f6469676573745f76616c756542d1d278187061796c6f61645f7369676e61747572655f737472756374a16f7369676e61747572655f76616c756542515278197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f61646564", "outcome": "loaded", "document_offset": 214, "cryptainer_state": "FINISHED", "ciphertext_hex": "c1c2c3c4c5c6", "findings": [], "one_call_writer": false},
  {"name": "empty_payload", "description": "No chunk at all: an empty ciphertext, e.g. an empty payload with a stream cipher", "filename": "x.flightbox", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f61646564a470637279707461696e65725f73746174656846494e495348454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373a163746167420a0b6e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a2747061796c6f61645f6469676573745f76616c756542d1d278187061796c6f61645f7369676e61747572655f737472756374a16f7369676e61747572655f76616c756542515278197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f61646564", "outcome": "loaded", "document_offset": 206, "cryptainer_state": "FINISHED", "ciphertext_hex": "", "findings": [], "one_call_writer": true},
  {"name": "empty_and_non_shortest_chunks", "description": "An empty chunk, and a chunk length not in its shortest form, are accepted", "filename": "x.flightbox", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656440590004c1c2c3c45a00000002c5c6a470637279707461696e65725f73746174656846494e495348454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373a163746167420a0b6e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a2747061796c6f61645f6469676573745f76616c756542d1d278187061796c6f61645f7369676e61747572655f737472756374a16f7369676e61747572655f76616c756542515278197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f61646564", "outcome": "loaded", "document_offset": 221, "cryptainer_state": "FINISHED", "ciphertext_hex": "c1c2c3c4c5c6", "findings": [], "one_call_writer": false},
  {"name": "amended", "description": "Tail without signature struct, then an amendment adding it: the amendment is the cryptainer", "filename": "x.flightbox", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656444c1c2c3c4a470637279707461696e65725f73746174656846494e495348454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373a163746167420a0b6e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a1747061796c6f61645f6469676573745f76616c756542d1d278197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f61646564a470637279707461696e65725f73746174656846494e495348454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373a163746167420a0b6e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a2747061796c6f61645f6469676573745f76616c756542d1d278187061796c6f61645f7369676e61747572655f737472756374a16f7369676e61747572655f76616c756542515278197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f61646564", "outcome": "loaded", "document_offset": 437, "cryptainer_state": "FINISHED", "ciphertext_hex": "c1c2c3c4", "findings": [], "one_call_writer": false},
  {"name": "unfinished", "description": "Head and chunks of a recording in progress, under its temporary name", "filename": "x.flightbox~", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656444c1c2c3c442c5c6", "outcome": "loaded", "document_offset": 12, "cryptainer_state": "STARTED", "ciphertext_hex": "c1c2c3c4c5c6", "findings": [], "one_call_writer": false},
  {"name": "tail_cut_off", "description": "A finished file cut right after its last chunk, under its final name", "filename": "x.flightbox", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656444c1c2c3c4", "outcome": "loaded", "document_offset": 12, "cryptainer_state": "STARTED", "ciphertext_hex": "c1c2c3c4", "findings": [{"criticity": "WARNING", "offset": 12, "message": "is unfinished, although its file has a final name"}], "one_call_writer": false},
  {"name": "cut_in_chunk_header", "description": "Cut inside the 4-byte length of a chunk header", "filename": "x.flightbox~", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656444c1c2c3c45a0000", "outcome": "loaded", "document_offset": 12, "cryptainer_state": "STARTED", "ciphertext_hex": "c1c2c3c4", "findings": [{"criticity": "WARNING", "offset": 211, "message": "Incomplete chunk at offset 211, cut in its header"}], "one_call_writer": false},
  {"name": "cut_in_chunk", "description": "Cut inside a chunk: the bytes present belong to the ciphertext", "filename": "x.flightbox~", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656444c1c2c3c44ac5c6", "outcome": "loaded", "document_offset": 12, "cryptainer_state": "STARTED", "ciphertext_hex": "c1c2c3c4c5c6", "findings": [{"criticity": "WARNING", "offset": 211, "message": "Incomplete chunk at offset 211, 2 of its 10 bytes present"}], "one_call_writer": false},
  {"name": "cut_in_tail", "description": "A finished file cut inside its tail, under its final name", "filename": "x.flightbox", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656444c1c2c3c4a470637279707461696e65725f73746174656846494e495348454473637279707461696e65725f6d", "outcome": "loaded", "document_offset": 12, "cryptainer_state": "STARTED", "ciphertext_hex": "c1c2c3c4", "findings": [{"criticity": "WARNING", "offset": 12, "message": "is unfinished, although its file has a final name"}, {"criticity": "WARNING", "offset": 211, "message": "Incomplete document at offset 211"}], "one_call_writer": false},
  {"name": "cut_map_with_duplicate_key", "description": "A map cut after holding the same key twice is cut, not invalid", "filename": "x.flightbox~", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656444c1c2c3c4a3616101616102", "outcome": "loaded", "document_offset": 12, "cryptainer_state": "STARTED", "ciphertext_hex": "c1c2c3c4", "findings": [{"criticity": "WARNING", "offset": 211, "message": "Incomplete document at offset 211"}], "one_call_writer": false},
  {"name": "invalid_item_array", "description": "An array after the chunks of an interrupted recording", "filename": "x.flightbox~", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656444c1c2c3c4810142c5c6", "outcome": "loaded", "document_offset": 12, "cryptainer_state": "STARTED", "ciphertext_hex": "c1c2c3c4", "findings": [{"criticity": "ERROR", "offset": 211, "message": "Invalid item at offset 211: neither a byte string nor a map (initial byte 0x81)"}], "one_call_writer": false},
  {"name": "invalid_item_text_string", "description": "A text string, even cut, is invalid from its first byte", "filename": "x.flightbox~", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656444c1c2c3c4656162", "outcome": "loaded", "document_offset": 12, "cryptainer_state": "STARTED", "ciphertext_hex": "c1c2c3c4", "findings": [{"criticity": "ERROR", "offset": 211, "message": "Invalid item at offset 211: neither a byte string nor a map (initial byte 0x65)"}], "one_call_writer": false},
  {"name": "invalid_item_indefinite_chunk", "description": "A byte string of indefinite length", "filename": "x.flightbox~", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656444c1c2c3c45f41c1ff", "outcome": "loaded", "document_offset": 12, "cryptainer_state": "STARTED", "ciphertext_hex": "c1c2c3c4", "findings": [{"criticity": "ERROR", "offset": 211, "message": "Invalid item at offset 211: byte string of indefinite length or with reserved additional information"}], "one_call_writer": false},
  {"name": "invalid_item_reserved_chunk_header", "description": "A byte string header with reserved additional information 28", "filename": "x.flightbox~", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656444c1c2c3c45c", "outcome": "loaded", "document_offset": 12, "cryptainer_state": "STARTED", "ciphertext_hex": "c1c2c3c4", "findings": [{"criticity": "ERROR", "offset": 211, "message": "Invalid item at offset 211: byte string of indefinite length or with reserved additional information"}], "one_call_writer": false},
  {"name": "chunk_after_tail", "description": "A chunk appended to a finished file", "filename": "x.flightbox", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656444c1c2c3c4a470637279707461696e65725f73746174656846494e495348454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373a163746167420a0b6e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a2747061796c6f61645f6469676573745f76616c756542d1d278187061796c6f61645f7369676e61747572655f737472756374a16f7369676e61747572655f76616c756542515278197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656442c5c6", "outcome": "loaded", "document_offset": 211, "cryptainer_state": "FINISHED", "ciphertext_hex": "c1c2c3c4", "findings": [{"criticity": "ERROR", "offset": 483, "message": "Invalid item at offset 483: chunk after the tail of the file"}], "one_call_writer": false},
  {"name": "document_too_long", "description": "A map needing more than 16 MiB (a 20 MiB byte string inside), although cut", "filename": "x.flightbox~", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656444c1c2c3c4a161615a01400000", "outcome": "loaded", "document_offset": 12, "cryptainer_state": "STARTED", "ciphertext_hex": "c1c2c3c4", "findings": [{"criticity": "ERROR", "offset": 211, "message": "Invalid document at offset 211: longer than 16777216 bytes"}], "one_call_writer": false},
  {"name": "ill_formed_document", "description": "A map holding an integer with reserved additional information 28", "filename": "x.flightbox~", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656444c1c2c3c4a161611c", "outcome": "loaded", "document_offset": 12, "cryptainer_state": "STARTED", "ciphertext_hex": "c1c2c3c4", "findings": [{"criticity": "ERROR", "offset": 211, "message": "Invalid document at offset 211: "}], "one_call_writer": false},
  {"name": "document_too_deep", "description": "A map cut after the initial byte of an array nested 65 levels deep is invalid, not cut", "filename": "x.flightbox~", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656444c1c2c3c4a1616181818181818181818181818181818181818181818181818181818181818181818181818181818181818181818181818181818181818181818181818181818181", "outcome": "loaded", "document_offset": 12, "cryptainer_state": "STARTED", "ciphertext_hex": "c1c2c3c4", "findings": [{"criticity": "ERROR", "offset": 211, "message": "Invalid document at offset 211: Nesting depth of arrays and maps exceeds 64"}], "one_call_writer": false},
  {"name": "document_with_duplicate_key", "description": "A complete map refused by the WA-CBOR decoding rules (duplicate key)", "filename": "x.flightbox~", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656444c1c2c3c4a2616101616102", "outcome": "loaded", "document_offset": 12, "cryptainer_state": "STARTED", "ciphertext_hex": "c1c2c3c4", "findings": [{"criticity": "ERROR", "offset": 211, "message": "Invalid document at offset 211: "}], "one_call_writer": false},
  {"name": "amendment_with_inline_ciphertext", "description": "An amendment whose payload_ciphertext_struct is inline", "filename": "x.flightbox", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656444c1c2c3c4a470637279707461696e65725f73746174656846494e495348454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373a163746167420a0b6e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a2747061796c6f61645f6469676573745f76616c756542d1d278187061796c6f61645f7369676e61747572655f737472756374a16f7369676e61747572655f76616c756542515278197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f61646564a470637279707461696e65725f73746174656846494e495348454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373a163746167420a0b6e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a2747061796c6f61645f6469676573745f76616c756542d1d278187061796c6f61645f7369676e61747572655f737472756374a16f7369676e61747572655f76616c756542515278197061796c6f61645f636970686572746578745f737472756374a270636970686572746578745f76616c756541c173636970686572746578745f6c6f636174696f6e66696e6c696e65", "outcome": "loaded", "document_offset": 211, "cryptainer_state": "FINISHED", "ciphertext_hex": "c1c2c3c4", "findings": [{"criticity": "ERROR", "offset": 483, "message": "Invalid document at offset 483: its payload_ciphertext_struct is not the offloaded marker"}], "one_call_writer": false},
  {"name": "metadata_differs", "description": "Head and tail with different cryptainer_metadata", "filename": "x.flightbox", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461a1616101757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656444c1c2c3c4a470637279707461696e65725f73746174656846494e495348454473637279707461696e65725f6d65746164617461a1616102757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373a163746167420a0b6e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a2747061796c6f61645f6469676573745f76616c756542d1d278187061796c6f61645f7369676e61747572655f737472756374a16f7369676e61747572655f76616c756542515278197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f61646564", "outcome": "loaded", "document_offset": 214, "cryptainer_state": "FINISHED", "ciphertext_hex": "c1c2c3c4", "findings": [{"criticity": "ERROR", "offset": 214, "message": "Document at offset 214 differs from the document at offset 12, at cryptainer_metadata.a"}], "one_call_writer": false},
  {"name": "nan_in_metadata", "description": "Head and tail holding the same NaN: equal by their deterministic encodings", "filename": "x.flightbox", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461a16161f97e00757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656444c1c2c3c4a470637279707461696e65725f73746174656846494e495348454473637279707461696e65725f6d65746164617461a16161f97e00757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373a163746167420a0b6e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a2747061796c6f61645f6469676573745f76616c756542d1d278187061796c6f61645f7369676e61747572655f737472756374a16f7369676e61747572655f76616c756542515278197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f61646564", "outcome": "loaded", "document_offset": 216, "cryptainer_state": "FINISHED", "ciphertext_hex": "c1c2c3c4", "findings": [], "one_call_writer": false},
  {"name": "integer_against_float", "description": "1 in the metadata of the head, 1.0 in the metadata of the tail", "filename": "x.flightbox", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461a1616101757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656444c1c2c3c4a470637279707461696e65725f73746174656846494e495348454473637279707461696e65725f6d65746164617461a16161f93c00757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373a163746167420a0b6e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a2747061796c6f61645f6469676573745f76616c756542d1d278187061796c6f61645f7369676e61747572655f737472756374a16f7369676e61747572655f76616c756542515278197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f61646564", "outcome": "loaded", "document_offset": 214, "cryptainer_state": "FINISHED", "ciphertext_hex": "c1c2c3c4", "findings": [{"criticity": "ERROR", "offset": 214, "message": "Document at offset 214 differs from the document at offset 12, at cryptainer_metadata.a"}], "one_call_writer": false},
  {"name": "two_started_documents", "description": "Two documents in state STARTED: the second one is the cryptainer", "filename": "x.flightbox~", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656444c1c2c3c4a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f61646564", "outcome": "loaded", "document_offset": 211, "cryptainer_state": "STARTED", "ciphertext_hex": "c1c2c3c4", "findings": [{"criticity": "ERROR", "offset": 211, "message": "Document at offset 211 has cryptainer_state 'STARTED' instead of 'FINISHED'"}], "one_call_writer": false},
  {"name": "head_finished", "description": "A head in state FINISHED: the tail is then also compared as an amendment of it", "filename": "x.flightbox", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f73746174656846494e495348454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656444c1c2c3c4a470637279707461696e65725f73746174656846494e495348454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373a163746167420a0b6e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a2747061796c6f61645f6469676573745f76616c756542d1d278187061796c6f61645f7369676e61747572655f737472756374a16f7369676e61747572655f76616c756542515278197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f61646564", "outcome": "loaded", "document_offset": 212, "cryptainer_state": "FINISHED", "ciphertext_hex": "c1c2c3c4", "findings": [{"criticity": "ERROR", "offset": 12, "message": "Document at offset 12 has cryptainer_state 'FINISHED' instead of 'STARTED'"}, {"criticity": "ERROR", "offset": 212, "message": "Document at offset 212 changes payload_cipher_layers[0].payload_ciphertext_signatures[0].payload_digest_value, set by the document at offset 12"}, {"criticity": "ERROR", "offset": 212, "message": "Document at offset 212 changes payload_cipher_layers[0].payload_macs, set by the document at offset 12"}], "one_call_writer": false},
  {"name": "late_field_name_in_metadata", "description": "A payload_macs key inside cryptainer_metadata is not a late field", "filename": "x.flightbox", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461a16c7061796c6f61645f6d61637301757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656444c1c2c3c4a470637279707461696e65725f73746174656846494e495348454473637279707461696e65725f6d65746164617461a16c7061796c6f61645f6d61637302757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373a163746167420a0b6e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a2747061796c6f61645f6469676573745f76616c756542d1d278187061796c6f61645f7369676e61747572655f737472756374a16f7369676e61747572655f76616c756542515278197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f61646564", "outcome": "loaded", "document_offset": 225, "cryptainer_state": "FINISHED", "ciphertext_hex": "c1c2c3c4", "findings": [{"criticity": "ERROR", "offset": 225, "message": "Document at offset 225 differs from the document at offset 12, at cryptainer_metadata.payload_macs"}], "one_call_writer": false},
  {"name": "key_ciphertext_differs", "description": "The wrapped key of the tail differs from the one of the head", "filename": "x.flightbox", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656444c1c2c3c4a470637279707461696e65725f73746174656846494e495348454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373a163746167420a0b6e6b65795f63697068657274657874420103781d7061796c6f61645f636970686572746578745f7369676e61747572657381a2747061796c6f61645f6469676573745f76616c756542d1d278187061796c6f61645f7369676e61747572655f737472756374a16f7369676e61747572655f76616c756542515278197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f61646564", "outcome": "loaded", "document_offset": 211, "cryptainer_state": "FINISHED", "ciphertext_hex": "c1c2c3c4", "findings": [{"criticity": "ERROR", "offset": 211, "message": "Document at offset 211 differs from the document at offset 12, at payload_cipher_layers[0].key_ciphertext"}], "one_call_writer": false},
  {"name": "amendment_replaces_signature", "description": "An amendment with another value for a signature struct of the tail", "filename": "x.flightbox", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656444c1c2c3c4a470637279707461696e65725f73746174656846494e495348454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373a163746167420a0b6e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a2747061796c6f61645f6469676573745f76616c756542d1d278187061796c6f61645f7369676e61747572655f737472756374a16f7369676e61747572655f76616c756542515278197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f61646564a470637279707461696e65725f73746174656846494e495348454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373a163746167420a0b6e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a2747061796c6f61645f6469676573745f76616c756542d1d278187061796c6f61645f7369676e61747572655f737472756374a16f7369676e61747572655f76616c756542515378197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f61646564", "outcome": "loaded", "document_offset": 483, "cryptainer_state": "FINISHED", "ciphertext_hex": "c1c2c3c4", "findings": [{"criticity": "ERROR", "offset": 483, "message": "Document at offset 483 replaces payload_cipher_layers[0].payload_ciphertext_signatures[0].payload_signature_struct, present in the document at offset 211"}], "one_call_writer": false},
  {"name": "amendment_removes_signature", "description": "An amendment without a signature struct of the tail", "filename": "x.flightbox", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656444c1c2c3c4a470637279707461696e65725f73746174656846494e495348454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373a163746167420a0b6e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a2747061796c6f61645f6469676573745f76616c756542d1d278187061796c6f61645f7369676e61747572655f737472756374a16f7369676e61747572655f76616c756542515278197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f61646564a470637279707461696e65725f73746174656846494e495348454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373a163746167420a0b6e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a1747061796c6f61645f6469676573745f76616c756542d1d278197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f61646564", "outcome": "loaded", "document_offset": 483, "cryptainer_state": "FINISHED", "ciphertext_hex": "c1c2c3c4", "findings": [{"criticity": "ERROR", "offset": 483, "message": "Document at offset 483 removes payload_cipher_layers[0].payload_ciphertext_signatures[0].payload_signature_struct, present in the document at offset 211"}], "one_call_writer": false},
  {"name": "amendment_changes_macs", "description": "An amendment with other MAC tags than the tail", "filename": "x.flightbox", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656444c1c2c3c4a470637279707461696e65725f73746174656846494e495348454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373a163746167420a0b6e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a2747061796c6f61645f6469676573745f76616c756542d1d278187061796c6f61645f7369676e61747572655f737472756374a16f7369676e61747572655f76616c756542515278197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f61646564a470637279707461696e65725f73746174656846494e495348454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373a163746167420a0c6e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a2747061796c6f61645f6469676573745f76616c756542d1d278187061796c6f61645f7369676e61747572655f737472756374a16f7369676e61747572655f76616c756542515278197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f61646564", "outcome": "loaded", "document_offset": 483, "cryptainer_state": "FINISHED", "ciphertext_hex": "c1c2c3c4", "findings": [{"criticity": "ERROR", "offset": 483, "message": "Document at offset 483 changes payload_cipher_layers[0].payload_macs, set by the document at offset 211"}], "one_call_writer": false},
  {"name": "legacy_signature_list_amendment", "description": "Legacy payload_signatures name: an amendment replacing a signature struct", "filename": "x.flightbox", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102727061796c6f61645f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f6164656444c1c2c3c4a470637279707461696e65725f73746174656846494e495348454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373a163746167420a0b6e6b65795f63697068657274657874420102727061796c6f61645f7369676e61747572657381a2747061796c6f61645f6469676573745f76616c756542d1d278187061796c6f61645f7369676e61747572655f737472756374a16f7369676e61747572655f76616c756542515278197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f61646564a470637279707461696e65725f73746174656846494e495348454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373a163746167420a0b6e6b65795f63697068657274657874420102727061796c6f61645f7369676e61747572657381a2747061796c6f61645f6469676573745f76616c756542d1d278187061796c6f61645f7369676e61747572655f737472756374a16f7369676e61747572655f76616c756542515378197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f61646564", "outcome": "loaded", "document_offset": 459, "cryptainer_state": "FINISHED", "ciphertext_hex": "c1c2c3c4", "findings": [{"criticity": "ERROR", "offset": 459, "message": "Document at offset 459 replaces payload_cipher_layers[0].payload_signatures[0].payload_signature_struct, present in the document at offset 199"}], "one_call_writer": false},
  {"name": "document_file", "description": "A WA-CBOR document named as a flightbox file", "filename": "x.flightbox", "file_hex": "a470637279707461696e65725f73746174656846494e495348454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373a163746167420a0b6e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a2747061796c6f61645f6469676573745f76616c756542d1d278187061796c6f61645f7369676e61747572655f737472756374a16f7369676e61747572655f76616c756542515278197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f61646564", "outcome": "refused", "reason": "doesn't start with the flightbox label"},
  {"name": "other_label_tag", "description": "The label of RFC 9277 with another tag (0x57414354)", "filename": "x.flightbox", "file_hex": "d9d9f8da5741435443424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f61646564", "outcome": "refused", "reason": "doesn't start with the flightbox label"},
  {"name": "label_only", "description": "The label without any document", "filename": "x.flightbox", "file_hex": "d9d9f8da5741435343424f52", "outcome": "refused", "reason": "holds no complete cryptainer: no document at offset 12"},
  {"name": "chunk_before_head", "description": "The label followed by a chunk", "filename": "x.flightbox", "file_hex": "d9d9f8da5741435343424f5244c1c2c3c4a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f61646564", "outcome": "refused", "reason": "holds no complete cryptainer: Chunk at offset 12 before any document"},
  {"name": "cut_in_head", "description": "A file cut inside its head", "filename": "x.flightbox~", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279", "outcome": "refused", "reason": "holds no complete cryptainer: Incomplete document at offset 12"},
  {"name": "head_with_duplicate_key", "description": "A head refused by the WA-CBOR decoding rules", "filename": "x.flightbox", "file_hex": "d9d9f8da5741435343424f52a261610161610244c1c2c3c4", "outcome": "refused", "reason": "holds no complete cryptainer: Invalid document at offset 12"},
  {"name": "head_without_marker", "description": "A head whose payload_ciphertext_struct is inline", "filename": "x.flightbox", "file_hex": "d9d9f8da5741435343424f52a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a270636970686572746578745f76616c75654073636970686572746578745f6c6f636174696f6e66696e6c696e65", "outcome": "refused", "reason": "holds no complete cryptainer: Invalid document at offset 12: its payload_ciphertext_struct is not the offloaded marker"},
  {"name": "head_too_long", "description": "A head needing more than 16 MiB (a 20 MiB byte string inside), although cut", "filename": "x.flightbox~", "file_hex": "d9d9f8da5741435343424f52a161615a01400000", "outcome": "refused", "reason": "holds no complete cryptainer: Invalid document at offset 12: longer than 16777216 bytes"},
  {"name": "head_ill_formed", "description": "A head holding an integer with reserved additional information 28", "filename": "x.flightbox", "file_hex": "d9d9f8da5741435343424f52a161611c44c1c2c3c4", "outcome": "refused", "reason": "holds no complete cryptainer: Invalid document at offset 12"},
  {"name": "head_is_an_array", "description": "An array instead of the head", "filename": "x.flightbox", "file_hex": "d9d9f8da5741435343424f5280a470637279707461696e65725f7374617465675354415254454473637279707461696e65725f6d65746164617461f6757061796c6f61645f6369706865725f6c617965727381a36c7061796c6f61645f6d616373f66e6b65795f63697068657274657874420102781d7061796c6f61645f636970686572746578745f7369676e61747572657381a078197061796c6f61645f636970686572746578745f737472756374a173636970686572746578745f6c6f636174696f6e696f66666c6f61646564", "outcome": "refused", "reason": "holds no complete cryptainer: Invalid item at offset 12: neither a byte string nor a map"}
]
```
