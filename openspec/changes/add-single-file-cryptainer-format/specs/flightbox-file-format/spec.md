## Purpose

Defines the flightbox file, a single append-only file which holds a cryptainer and its payload ciphertext: its layout, what writers produce when streaming or in one call, and what readers accept, refuse and report, so that every reader gives each file the same meaning.

## ADDED Requirements

### Requirement: Layout of a flightbox file
A flightbox file SHALL be a CBOR sequence made, in this order, of: the label; one cryptainer document, the head; zero or more ciphertext chunks; then zero or more cryptainer documents, the first being the tail and the next ones amendments. The payload ciphertext of the cryptainer SHALL be the concatenation of the content of the chunks, in file order.

#### Scenario: Finished recording
- **WHEN** a recording is streamed into a flightbox file and finalized
- **THEN** the file holds the label, the head, the chunks and the tail, in this order, and nothing else

#### Scenario: Unfinished recording
- **WHEN** a recording is streamed into a flightbox file and the process is killed before finalization
- **THEN** the file holds the label, the head and the chunks written so far

#### Scenario: Empty payload with a stream cipher
- **WHEN** an empty payload is encrypted into a flightbox file with a cryptoconf whose only payload cipher layer is `CHACHA20_POLY1305`
- **THEN** the file holds the label, the head and the tail, without any chunk, and the library decrypts it to an empty payload

### Requirement: Label of the file
A flightbox file SHALL start with the 12 bytes `D9 D9 F8 DA 57 41 43 53 43 42 4F 52`, which are the CBOR sequence label of RFC 9277 with the tag 1463894867 (`0x57414353`, ASCII `WACS`). The label SHALL appear once, at offset 0. A later layout which current readers cannot read correctly SHALL use another tag.

#### Scenario: Label written first
- **WHEN** a flightbox file is written, by streaming or in one call
- **THEN** its first 12 bytes are `D9 D9 F8 DA 57 41 43 53 43 42 4F 52`, and the head starts at offset 12

#### Scenario: Other tag in the label
- **WHEN** a file starting with `D9 D9 F8 DA 57 41 43 54 43 42 4F 52` is loaded as a flightbox file
- **THEN** loading fails with an error stating that the file is not a flightbox file

### Requirement: Documents of a flightbox file
Each document SHALL be a WA-CBOR document whose top-level item is a cryptainer map, with `payload_ciphertext_struct` equal to the offloaded payload marker, and of at most 16 MiB. Writers SHALL give the state `STARTED` to the head, and the state `FINISHED` to the tail and to amendments. Writers SHALL use the deterministic WA-CBOR encoding, as for a cryptainer file of the two-file layout.

#### Scenario: Documents reusable as cryptainer files
- **WHEN** the bytes of the tail of a finished flightbox file are saved as `x.crypt.cbor`, and the content of its chunks as `x.crypt.cbor.payload`
- **THEN** `x.crypt.cbor` loads and decrypts to the same payload as the flightbox file

#### Scenario: Head holds the wrapped keys
- **WHEN** the head of a flightbox file is decoded alone
- **THEN** it is a cryptainer in state `STARTED`, with the key ciphertext of each payload cipher layer, and without MAC tags, digests nor signatures

### Requirement: Ciphertext chunks
Each chunk SHALL be a CBOR byte string of definite length, holding raw ciphertext bytes. Writers SHALL write the length in its shortest form, and SHALL NOT write empty chunks. Chunk boundaries SHALL carry no meaning: readers SHALL return the same ciphertext whatever the chunking, and SHALL accept empty chunks and lengths which are not in their shortest form.

#### Scenario: Chunk header
- **WHEN** a writer appends a chunk of 1000 ciphertext bytes
- **THEN** it appends the 3 bytes `59 03 E8` followed by these 1000 bytes, unchanged

#### Scenario: Chunking does not matter
- **WHEN** two flightbox files hold the same documents, and the same ciphertext cut into chunks of different sizes
- **THEN** both load to equal cryptainers

### Requirement: Streamed writing is append-only
A writer which streams a recording SHALL only append to the file: the label and the head before any ciphertext, then each chunk as its ciphertext is produced, then the tail at finalization. It SHALL NOT seek back, nor rewrite bytes already written, and SHALL NOT hold the whole ciphertext in memory.

#### Scenario: Head on disk before the ciphertext
- **WHEN** an encryption stream to a flightbox file is created, and no payload chunk was given yet
- **THEN** the temporary file already holds the label and the complete head

#### Scenario: Bytes already written never change
- **WHEN** the content of the temporary file is read after each payload chunk, and after finalization
- **THEN** each content read is a prefix of the next one

### Requirement: Head and tail are committed to the storage device
A streaming writer SHALL ask the operating system to commit the file to the storage device once the label and the head are written, before it accepts ciphertext. It SHALL do the same once the tail is written, before the file gets its final name.

#### Scenario: Head committed
- **WHEN** an encryption stream to a flightbox file is created
- **THEN** a commit of the file to the storage device was requested after the head was written, and before the first chunk is written

### Requirement: Failed streamed writing
When a streamed writing fails or is aborted, it SHALL leave no file under the final name, and SHALL leave an existing file of that name untouched. The temporary file SHALL be kept, as a loadable unfinished cryptainer, when the writer was asked to keep an initial cryptainer for recovery. Otherwise it SHALL be deleted. A failure before the head is committed to the storage device SHALL always delete the temporary file, which then holds no loadable cryptainer.

#### Scenario: Failure with recovery asked
- **WHEN** an encryption stream created with an initial cryptainer dump fails while encrypting a chunk
- **THEN** `x.flightbox~` is kept and loads as a `STARTED` cryptainer with the ciphertext written so far, and no `x.flightbox` exists

#### Scenario: Failure without recovery asked
- **WHEN** a one-call streamed encryption, which asks for no initial cryptainer dump, fails while reading its payload
- **THEN** neither `x.flightbox~` nor `x.flightbox` exists afterwards

#### Scenario: Failure while writing the head
- **WHEN** the commit of the label and head of a flightbox file fails, for a streamed writing asking for an initial cryptainer dump or for a writing in one call
- **THEN** the error is raised, and neither `x.flightbox~` nor `x.flightbox` exists afterwards

### Requirement: Writing a flightbox file in one call
A `FINISHED` cryptainer whose ciphertext is in memory SHALL be written in one call as: label; head, which is the cryptainer with its late fields reset (state `STARTED`, `payload_macs` null, no digest values nor signature structs); the ciphertext in chunks of 1 MiB, the last one shorter; tail, the cryptainer itself. The file SHALL be written under the final name followed by `~`, then renamed.

#### Scenario: Round trip
- **WHEN** a `FINISHED` cryptainer with an inline ciphertext is dumped to `x.flightbox`, then loaded back
- **THEN** the loaded cryptainer equals the original, and the load reports no finding

#### Scenario: Deterministic output
- **WHEN** the same `FINISHED` cryptainer is dumped in one call to two flightbox files
- **THEN** both files hold the same bytes

#### Scenario: Same documents as a streamed file
- **WHEN** the cryptainer loaded from a streamed, finished flightbox file is dumped in one call to another flightbox file
- **THEN** the heads of both files hold the same bytes, and so do their tails

#### Scenario: Unfinished cryptainer refused
- **WHEN** a `STARTED` cryptainer is dumped in one call to a flightbox file
- **THEN** the dump fails, and no file is created

### Requirement: Item boundaries come from the CBOR structure
A reader SHALL find where each item ends from the CBOR well-formedness rules alone (RFC 8949 appendix C), examining its bytes in order, before applying any WA-CBOR or cryptainer rule to it. An item which needs bytes beyond the end of the file, before any ill-formed byte, SHALL be a cut item. Any other item SHALL be a complete item, valid or invalid, an ill-formed item being invalid.

#### Scenario: Truncated map holding a duplicate key
- **WHEN** a file ends inside a map which already holds the same key twice
- **THEN** the map is a cut item, not an invalid one, for every reader

### Requirement: The scan of items bounds their nesting
For the scan of an item, the initial byte of an array or a map nested more than 64 levels deep (the item having depth 1, an array or a map which is the content of a tag not counting), or of a tag nested more than 64 levels deep in tags, SHALL be an ill-formed byte, since the WA-CBOR decoding rules refuse such items anyway. So finding the end of an item SHALL need bounded memory, whatever its size.

#### Scenario: Truncated map nested too deep
- **WHEN** a file ends inside a map, after the initial byte of an array nested 65 levels deep
- **THEN** the map is an invalid item, not a cut one, for every reader

### Requirement: The last complete document is the cryptainer
When a flightbox file is loaded, the cryptainer returned SHALL be the last complete document read, with the ciphertext of the chunks read. No operation SHALL use an earlier document as the cryptainer, including listing, summarizing and metadata extraction. The state of the cryptainer SHALL be the state of that document, whatever the file name.

#### Scenario: Amended file
- **WHEN** a flightbox file holding a tail without signature and an amendment with a signature is loaded
- **THEN** the cryptainer returned is the amendment, with its signature

#### Scenario: Head only
- **WHEN** a file named `x.flightbox~` holds a head and chunks, but no tail
- **THEN** it loads as a cryptainer in state `STARTED`, with the ciphertext of the chunks

### Requirement: Loading without the ciphertext
Loading a flightbox file without its payload ciphertext SHALL return the same document as loading it with the ciphertext, and SHALL report the same findings. It SHALL read the documents and the chunk headers, and SHALL NOT read the content of the chunks.

#### Scenario: Metadata of a big recording
- **WHEN** the metadata of a flightbox file holding 10,000 chunks of 1 MiB is extracted
- **THEN** the bytes read from the file are those of the label, the documents and the chunk headers only

### Requirement: Recognition of flightbox files
A file SHALL be read as a flightbox file when its name, without a temporary `~` suffix, ends with `.flightbox` in any letter case, or when its name has no recognized extension and its content starts with the label. A file named as a flightbox file which does not start with the label SHALL be refused with an error naming the file.

#### Scenario: Name without recognized extension
- **WHEN** a flightbox file is renamed to `recording.bin` and loaded with the filesystem cryptainer loader
- **THEN** it loads as a flightbox file

#### Scenario: Document under a flightbox name
- **WHEN** a WA-CBOR cryptainer document is renamed to `x.flightbox` and loaded
- **THEN** loading fails with an error naming `x.flightbox` and stating that it does not start with the flightbox label

### Requirement: Files without a valid head are refused
A reader SHALL refuse, with an error giving the offset and no partial result, a file whose label is missing or other, whose first item after the label is not a complete document, or whose head is refused by the WA-CBOR decoding rules or does not hold the offloaded payload marker.

#### Scenario: Cut inside the head
- **WHEN** a flightbox file is truncated in the middle of its head, then loaded
- **THEN** loading fails with an error stating that the file holds no complete cryptainer

#### Scenario: Chunk before the head
- **WHEN** a file holds the label followed by a chunk
- **THEN** loading fails with an error giving offset 12

### Requirement: Reading stops at the first invalid item
After the head, a reader SHALL stop at the first item which is invalid, keep what precedes it, and report an error finding giving its offset. Invalid items are, whether complete or cut: an item which is neither a definite-length byte string nor a map, and a chunk after a later document, both known from the first byte of the item; a map which needs more than 16 MiB.

#### Scenario: Garbage after the chunks of an interrupted recording
- **WHEN** a flightbox file without tail holds, after its third chunk, bytes that form a CBOR array
- **THEN** it loads as a `STARTED` cryptainer with the first three chunks, and an error finding gives the offset of the array

#### Scenario: Chunk after the tail
- **WHEN** a chunk is appended to a finished flightbox file, which is then loaded
- **THEN** it loads as the `FINISHED` cryptainer of the tail, with the ciphertext before the tail, and an error finding gives the offset of the extra chunk

### Requirement: Invalid complete maps
After the head, a complete map which is ill-formed, refused by the WA-CBOR decoding rules, or without the offloaded payload marker SHALL also be an invalid item, at which a reader stops.

#### Scenario: Inline ciphertext in an amendment
- **WHEN** a flightbox file holds an amendment whose `payload_ciphertext_struct` is inline
- **THEN** it loads with the tail as cryptainer, and an error finding gives the offset of the amendment

### Requirement: Files cut during a write stay loadable
When the last item of a file is a cut item which is not invalid, the bytes present of a cut chunk SHALL belong to the ciphertext, and a cut document SHALL be ignored. The loader SHALL report the cut item as a warning finding, giving its offset.

#### Scenario: Cut inside a chunk
- **WHEN** a flightbox file is truncated 100 bytes after the header of its third chunk, then loaded
- **THEN** it loads as a `STARTED` cryptainer whose ciphertext is the first two chunks followed by these 100 bytes, with a warning about an incomplete chunk

#### Scenario: Cut inside the tail
- **WHEN** a finished flightbox file is truncated in the middle of its tail, then loaded
- **THEN** it loads as a `STARTED` cryptainer with the whole ciphertext, with a warning about an incomplete document

### Requirement: Unfinished cryptainer under a final name
When a file whose name does not end with the temporary suffix `~` loads as a `STARTED` cryptainer, the loader SHALL report a warning finding stating that the cryptainer is unfinished although its file has a final name.

#### Scenario: Tail cut off a finished file
- **WHEN** a copy of a finished `x.flightbox` is truncated right after its last chunk, kept as `x.flightbox`, then loaded
- **THEN** it loads as a `STARTED` cryptainer, with a warning stating that it is unfinished under a final name

### Requirement: Consistency check of the documents
The loader SHALL check the documents read: the first SHALL have the state `STARTED` and the others `FINISHED`, and each SHALL equal the previous one once the late fields are removed from both, two trees being equal when their deterministic WA-CBOR encodings are identical. A document failing the check SHALL still be read, and reported.

#### Scenario: Normal finalization
- **WHEN** a flightbox file streamed and finalized by the library is loaded
- **THEN** the check reports no finding

#### Scenario: Metadata differs
- **WHEN** the `cryptainer_metadata` of the tail differs from the one of the head
- **THEN** the check reports a failure naming `cryptainer_metadata`

#### Scenario: NaN in the metadata
- **WHEN** head and tail hold the same `cryptainer_metadata`, containing a float NaN
- **THEN** the check reports no finding

#### Scenario: Integer and float
- **WHEN** the metadata of the head holds `1` where the metadata of the tail holds `1.0`
- **THEN** the check reports a failure naming `cryptainer_metadata`

#### Scenario: Tail in state STARTED
- **WHEN** a flightbox file holds two documents, both in state `STARTED`
- **THEN** the file loads as the second document, and the check reports a failure naming `cryptainer_state`

### Requirement: Late fields of the cryptainer
The late fields SHALL be identified by their path in the cryptainer structure: `cryptainer_state`; the `payload_macs` of each payload cipher layer; and the `payload_digest_value` and `payload_signature_struct` of each entry of `payload_ciphertext_signatures` (or legacy `payload_signatures`) and of `payload_plaintext_signatures`. A key of the same name elsewhere, such as in `cryptainer_metadata`, SHALL NOT be a late field.

#### Scenario: Late field name inside the metadata
- **WHEN** head and tail hold a `cryptainer_metadata` map with a `payload_macs` key, whose values differ
- **THEN** the check reports a failure naming `cryptainer_metadata`

#### Scenario: Wrapped key differs
- **WHEN** the `key_ciphertext` of a payload cipher layer of the tail differs from the one of the head
- **THEN** the check reports a failure naming this field

### Requirement: Amendments only add signatures
Between two `FINISHED` documents, the check SHALL also require that every `payload_macs` and `payload_digest_value` is equal in both, and that every `payload_signature_struct` of the earlier document is present and equal in the later one. The only difference permitted SHALL be the addition of `payload_signature_struct` fields which were missing.

#### Scenario: Signature added
- **WHEN** an amendment equals the tail, plus a `payload_signature_struct` which the tail lacked
- **THEN** the check reports no finding

#### Scenario: Signature replaced
- **WHEN** an amendment holds another value for a `payload_signature_struct` which the tail already had
- **THEN** the check reports a failure naming this field

#### Scenario: MAC tags changed
- **WHEN** an amendment holds other `payload_macs` than the tail
- **THEN** the check reports a failure naming `payload_macs`

### Requirement: Findings reach the decryption report
When a flightbox file is decrypted with an operation report, each load finding SHALL be added to that report, with an entry type specific to flightbox files, before the entries of the decryption: error criticity for consistency failures and invalid items, warning for cut items and unfinished names. The payload SHALL still be decrypted with the last complete document.

#### Scenario: Decryption of an inconsistent file
- **WHEN** a finished flightbox file whose head and tail hold different metadata is decrypted from a storage
- **THEN** the payload is returned, decrypted with the tail, and the operation report holds an error entry of the flightbox file type naming `cryptainer_metadata`

#### Scenario: Consistent file
- **WHEN** a flightbox file without any finding is decrypted
- **THEN** the operation report holds no entry of the flightbox file type

#### Scenario: Unfinished file
- **WHEN** a flightbox file without tail is decrypted from a storage
- **THEN** decryption fails as for any `STARTED` cryptainer, and the warning about its cut item is logged

### Requirement: Load findings are always logged
Each load finding SHALL be logged when the file is loaded, at error level for errors and at warning level for warnings, whether or not an operation report is given. Validating a flightbox file whose load gives an error finding SHALL fail with a validation error naming the finding.

#### Scenario: Loading without a report
- **WHEN** an inconsistent flightbox file is loaded with the filesystem cryptainer loader, without an operation report
- **THEN** the cryptainer is returned, and an error naming the failure is logged

#### Scenario: Validation of an inconsistent file
- **WHEN** an inconsistent flightbox file is validated through its storage
- **THEN** a validation error naming the failure is raised

### Requirement: Normative specification of the format
The repository SHALL contain a normative specification of the flightbox file format, usable by other implementations: label, item grammar, rules for writers, including what a writer of another implementation must expose, rules for readers (boundaries, refusals, invalid and cut items, consistency check), and hex test vectors of valid, cut, damaged and inconsistent files. The test suite SHALL check every vector.

#### Scenario: Test vectors checked
- **WHEN** the library's test suite runs
- **THEN** each hex test vector of the specification is loaded, and gives the outcome stated next to it: the cryptainer and ciphertext, the findings, or the refusal
