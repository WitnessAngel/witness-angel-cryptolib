# Single-file cryptainer format for streamed payloads: exploration

Follow-up: this exploration led to the OpenSpec change `add-single-file-cryptainer-format`, which names the single
file `<basename>.flightbox` (a "flightbox file", rather than the `.crypt.cborseq` suffix discussed below), and
specifies it in `docs/specifications/flightbox_file_format.md`.

Date: 2026-12-10. Status: audit, no code and no spec changed. Written from the sources on `dev` (20fe91a).

Question explored: today a cryptainer is either unsuitable for big payloads (ciphertext inside the document) or
unhandy (two files). What would be the best single-file format, in the spirit of tar or zip, that:

- stores the cryptainer metadata, and lets signatures and integrity tags be added without rewriting the whole file;
- stores the ciphertext as raw bytes, and lets it be streamed in while an audio or video stream is being recorded?

---

## Summary

- **The limitation is real for both Extended JSON and WA-CBOR.** Inline CBOR avoids the base64 inflation, but it is
  no more streamable than inline JSON. The two-file layout is the same in both formats.
- **The root cause is the document model, not the encoding.** Each payload cipher layer mixes the wrapped key, which
  must reach the disk before the first ciphertext byte, with tags that are only known at the end. A single-file
  format has to split the cryptainer in time: a head, the data, then a tail.
- **Recommendation: a CBOR sequence (RFC 8742) that wraps today's artifacts.** The file holds the `STARTED`
  cryptainer document, then the ciphertext as a series of byte strings, then the `FINISHED` cryptainer document. Both
  documents and the ciphertext bytes are exactly what the two-file layout writes today, so the flightbox cores, the
  validation and the decryptor stay untouched.
- **The two documents repeat the same early fields, so they can disagree.** The format therefore needs one rule
  (the last document is the cryptainer) and one check (the documents are equal apart from the tags), described in
  section 4.5. A tail holding only the tags would avoid the question, at the price of a new document type.
- **ZIP is the alternative** if the file must open in the archive tools of the operating system. It costs more code
  in every writer, a strict reader, and a file that looks corrupt after a crash.
- **Four questions are open** (section 7). The first one, whether opening with OS tools is a requirement, decides
  between the two.

---

## 1. Current state

### 1.1 The three layouts

| | Inline JSON | Inline CBOR | Offloaded (either format) |
|---|---|---|---|
| Size on disk | +33% (base64) | raw bytes | raw bytes |
| Streamed write | no | no: WA-CBOR writers must use definite lengths, so the length precedes the bytes | yes |
| Memory when writing | whole ciphertext | whole ciphertext | bounded |
| Files | 1 | 1 | 2, plus the `~` savegame while recording |

Sources:

- Inline ciphertext held in memory until serialization: C, Rust and Go specs
  (`openspec/specs/{c,rust,go}-flightbox-encryptor/spec.md`), and `encrypt_data()` in
  `src/wacryptolib/cryptainer/_encryptor.py`.
- Definite lengths and sorted keys for writers: `docs/specifications/wa_cbor_document_format.md` §4.
- Two-file layout and its names (`x.crypt.cbor`, `x.crypt.cbor.payload`, `x.crypt.cbor~`):
  `openspec/specs/cryptainer-file-naming/spec.md` and `src/wacryptolib/cryptainer/_filesystem.py`.
- Streamed writing: `CryptainerEncryptionPipeline` in `src/wacryptolib/cryptainer/_encryption_pipeline.py`. It opens
  the `.payload` file, dumps the `STARTED` cryptainer as `x.crypt.<format>~`, streams the chunks, then writes the
  `FINISHED` cryptainer and deletes the savegame.

### 1.2 Why a single document cannot be streamed

With sorted keys, both formats place the ciphertext between fields that are only known at the end. Checked on the
fixture pair `compatibility/cryptainers/2026_cbor_pairs/02_signed_authenticator_offloaded.crypt.{cbor,json}`:

```
WA-CBOR (keys sorted by encoded length, then bytes)   Extended JSON (keys sorted alphabetically)

keychain_uid                                           cryptainer_format
cryptainer_uid                                         cryptainer_metadata
cryptainer_state               <- known at the end     cryptainer_state              <- known at the end
cryptainer_format                                      cryptainer_uid
cryptainer_metadata                                    keychain_uid
payload_cipher_layers          <- mixed, see below     payload_cipher_layers         <- mixed, see below
payload_ciphertext_struct      <- the ciphertext       payload_ciphertext_struct     <- the ciphertext
payload_plaintext_signatures   <- known at the end     payload_plaintext_signatures  <- known at the end
```

(`payload_plaintext_signatures` is optional, and absent from cryptainers without plaintext signatures.)

Inside each item of `payload_cipher_layers`:

```
key_ciphertext, payload_cipher_algo, key_cipher_layers    <- known at start, needed to recover a crashed recording
payload_macs                                              <- known at the end
payload_ciphertext_signatures[j].payload_digest_value     <- known at the end
payload_ciphertext_signatures[j].payload_signature_struct <- known at the end
```

So whatever the encoding, a writer that streams the ciphertext into a single deterministic document would have to
write `cryptainer_state` and the tags before it knows them.

---

## 2. What a single-file format needs

```
 t0              recording                 stop          later
 +--------+------------------------------+---------+- - - - - - - -+
 | HEAD   | DATA (unknown length)        | TAIL    | AMENDMENTS    |
 | keys,  | raw ciphertext               | macs,   | late          |
 | conf   |                              | digests,| signatures    |
 |        |                              | sigs    |               |
 +--------+------------------------------+---------+- - - - - - - -+
 on disk before        appended            appended     appended
 the first data byte
```

Requirements, the first four being those of the question:

1. Metadata in the file, with signatures and tags added at the end without rewriting the ciphertext.
2. Ciphertext as raw bytes, no base64 and no transformation.
3. Ciphertext streamed in, its length unknown when recording starts.
4. One file.
5. **Head before data.** The wrapped keys must be on disk before the first ciphertext byte. Otherwise a crash, a
   power cut or the destruction of the device loses the whole recording, as the keys only exist in memory.
6. **Append-only, no seeking back.** This one is added by this exploration. Browser `WritableStream`s, used by the
   TypeScript bindings, cannot seek. Append-only is also what allows a device to upload a recording while it is
   being made, so that the evidence survives the device. It rules out any design that patches a header at the end.
7. **A truncated file stays readable** up to the cut, without a repair tool.

---

## 3. Candidates

### 3.1 Comparison

| | ZIP (stored, zip64, data descriptors) | TAR | CBOR sequence (RFC 8742) |
|---|---|---|---|
| Opens in OS tools | yes | yes | no (flightbox CLI, CBOR tools) |
| Unknown-length ciphertext without seeking | yes: sizes written after the data | no: the size sits in the header, so it needs fixed-size segment members | yes: one byte string per chunk |
| Overhead | one entry, about 100 bytes | 512 bytes plus padding per member | 3 bytes per chunk under 64 KiB, 5 bytes up to 4 GiB |
| Append the tail and later amendments | new entry plus a new central directory | new member, over the end marker | append an item |
| File after a crash | no central directory, so "corrupt" for every tool; needs a custom scan | readable up to the cut | readable up to the cut |
| New code in the C, Rust, Go and MicroPython writers | CRC32, zip64 structures | octal headers, checksums | almost none: byte-string headers |
| Reader ambiguity | high: central directory against local headers, duplicate names | medium: duplicate names, extended headers | low |
| Payloads above 4 GiB | zip64 | extended headers (plain ustar stops at 8 GiB) | native 64-bit lengths |

### 3.2 ZIP

The file would hold three stored (uncompressed) members: `cryptainer.cbor~` (the `STARTED` savegame), `payload`,
and `cryptainer.cbor` (the `FINISHED` document). A later amendment appends a new `cryptainer.cbor` member and a new
central directory.

- For: any user can open the file and see its members. Mature libraries exist for reading in every language.
- Against: each writer needs CRC32 and zip64.
- Against: while the payload member is open there is no central directory, so a crashed recording is a broken ZIP
  for every standard tool.
- Against: users may edit the archive with their tools, and the result is no longer the expected layout.
- Against: a ZIP file can be ambiguous, as explained below, so the reading side needs a strict reader of its own.

**Ambiguous files.** A ZIP file can be built so that two correct ZIP readers, given the same bytes, list different
members or return different content for the same member (a "parser differential"). ZIP stores the description of
each member twice, and nothing forces the two copies to agree:

```
+------------------------+
| local header of A      |  <- copy 1: name, size, CRC
| data of A              |
+------------------------+
| local header of B      |
| data of B              |
+------------------------+
| central directory      |  <- copy 2: names, sizes, offsets of A and B
+------------------------+
| end record             |  <- found by searching backwards from the end
+------------------------+
```

- Central directory against local headers: readers that seek start from the end record and trust the central
  directory. Readers that stream read front to back and trust the local headers. If the two copies disagree, the two
  families see different members.
- Duplicate names: a ZIP may hold two members called `cryptainer.cbor`. Some readers return the first, others the
  last.
- Data before or after the archive: as the archive is located from its end, bytes can sit before the first member,
  between members, or in a trailing comment. Readers differ on what they tolerate, and on which end record they pick
  when a comment contains a fake one.

Two Android bugs came from this. In "Master Key" (2013), the signature verifier and the installer picked different
copies of a duplicated name. In "Janus" (CVE-2017-13156), prepended bytes made one file both a validly signed APK
and a different executable.

For cryptainers, this would not break the cryptography: a signature only validates over the digest of whichever
payload the reader picked. The problem is that the file stops having a single meaning. For example, a ZIP could
hold two genuine signed recordings: one tool shows recording A with valid signatures, another shows recording B,
also valid. A chain-of-custody hash of the file identifies its bytes, but no longer which recording it contains.

General ZIP libraries are lenient by design, so the reading side could not just hand them the file. It would need
code that accepts a single canonical layout and rejects everything else:

- stored members only, with the expected names, in the expected order, and no duplicate names;
- every central directory entry equal to its local header;
- members contiguous from offset 0, with no gap, no trailing bytes and no comment;
- a single end record.

This is code to write and test, which reduces the main advantage of ZIP, its existing libraries. The CBOR sequence
has no index and is read front to back, so there is one way to parse it. The layout recommended below does repeat
the early fields of the cryptainer in its first and last maps; section 4.5 gives the rule and the check which keep
a single meaning for the file.

### 3.3 TAR

TAR has no index, so a truncated archive stays listable, and appending members is natural. But each member header
holds the member size and precedes the data. Without seeking back, the ciphertext has to be cut into members of a
size known in advance (`payload/000000`, `payload/000001`...), each with a 512-byte header. Listing or extracting the
archive then shows thousands of pieces. It is a chunk format with a heavy header, and it brings little over the CBOR
sequence apart from being listable with `tar`.

### 3.4 CBOR sequence

A CBOR sequence is the plain concatenation of CBOR items. Each item is self-delimiting, a truncated file is a valid
prefix, and appending an item is the normal way to extend it. Every implementation already encodes CBOR, and a
byte-string header is one type byte followed by a big-endian length. This is the recommended option, detailed in
section 4.

### 3.5 Two other options, not retained

**A single WA-CBOR document with indefinite lengths.** Readers are already required to accept indefinite-length
strings and maps, and unsorted keys (`wa_cbor_document_format.md` §5). A writer could therefore emit the root map
with the ciphertext as an indefinite-length byte string, and `payload_cipher_layers` after it. Existing readers
would load the result without any change. But duplicate keys are rejected, so `payload_cipher_layers`, which holds
the wrapped keys, could only be written once, after the ciphertext. A crashed recording would have no keys in the
file, and would still need a sidecar savegame. It also contradicts the rule that writers produce the deterministic
encoding.

**Head, one contiguous ciphertext span, tail, and a fixed-size footer pointing at the tail.** The ciphertext is
then a single raw span, and the writer does no framing at all. But a reader cannot find the end of the ciphertext
without seeking to the footer, so the file cannot be parsed from a pipe. And nothing can be interleaved with the
ciphertext, which closes the door to checkpoints (section 6).

---

## 4. Recommendation: a CBOR sequence wrapping today's artifacts

### 4.1 Layout

```
x.<ext>~   (renamed to x.<ext> at finalization)

+-------------------------------+
| label: d9d9f8 <tag> "BOR"     |  12 bytes, RFC 9277 magic number for CBOR sequences
+-------------------------------+
| map: cryptainer, STARTED      |  same bytes as today's x.crypt.cbor~
+-------------------------------+
| bstr: ciphertext chunk 1      |  3 to 5 byte header + raw bytes
| bstr: ciphertext chunk 2      |
| ...                           |
+-------------------------------+
| map: cryptainer, FINISHED     |  same bytes as today's x.crypt.cbor
+-------------------------------+
| map: cryptainer, FINISHED'    |  optional, appended later; the last one wins
+-------------------------------+
```

- The label is `d9 d9 f8`, then `da` and a 4-byte tag identifying the format, then `43 42 4f 52` (the byte string
  `BOR`), as defined by RFC 9277 §2.3. The 4-byte tag has to be chosen; such tags are registered with IANA on a
  first come, first served basis.
- A reader tells the items apart by their CBOR major type: a map is a cryptainer document, a byte string is a
  ciphertext chunk.
- The last map of the file is the cryptainer. If its state is `STARTED`, the recording is unfinished.
- A last chunk whose declared length exceeds the remaining bytes means a cut during a write. A recovery tool reads
  the bytes that are there.

### 4.2 Mapping from today's files

```
TODAY (two final files, three names)           SINGLE FILE (append-only)

x.crypt.cbor~         STARTED savegame   -->   first map
x.crypt.cbor.payload  raw ciphertext     -->   byte strings, in order
x.crypt.cbor          FINISHED document  -->   last map
delete x.crypt.cbor~                           rename x.<ext>~ to x.<ext>
```

The two embedded documents keep the marker `{"ciphertext_location": "offloaded"}`. The file is an envelope around
the existing artifacts, and "where the offloaded payload lives" becomes a matter for the loader: a sibling
`.payload` file, or the byte strings of the sequence.

### 4.3 What it gives

- **No change to the core.** The flightbox cores, the cryptainer validation and the decryptor stay as they are. The
  I/O layer gains a framing sink for writing, and a loader that concatenates the chunks. Concatenating in memory
  fits the current assumption that payloads are decrypted in memory on large machines.
- **Lossless conversion.** Going between this file and the two-file layout is pure repackaging, in both
  directions. It fits `flightbox convert-format`.
- **A full document as tail, not a delta.** It costs a few KB of duplicated key ciphertexts, but needs no merge
  logic and no new document type, and it gives a second copy of the wrapped keys. A later amendment adds
  signatures, for example one that the `ATTEMPT_SIGNING` policy could not obtain while the device was offline. In
  return, the documents of a file can disagree, which section 4.5 deals with.
- **Crash behaviour.** A truncated file is a valid prefix with the keys at the front, recoverable as described in
  `docs/audits/unfinished_cryptainer_decryption.md`. The bug reported in §6 of that audit, where the savegame and the
  finished cryptainer share one payload file and deleting the first deletes the payload of the second, cannot occur
  with a single file.
- **Format recognition.** The third byte (`f8` against `f7` for a self-described WA-CBOR document) separates the
  file from the existing formats, so the content detection of `wa_cbor_document_format.md` §8 extends without
  overlap.
- **Appending without seeking.** The same writer works on a file, a pipe, a socket or a browser stream.

### 4.4 What it costs

- **A new format, extension and recognition rule.** The file is not a WA-CBOR document (readers must reject bytes
  left over after the top-level item), so it needs its own suffix. `.crypt` is taken by legacy JSON cryptainers, and
  the listing rules of `cryptainer-file-naming` would get one more suffix.
- **An API addition in each non-Python encoder.** They do not expose the `STARTED` document today: the
  specification makes its dump optional (§7.2), and the Rust spec rejects, at compile time, a cryptainer written
  before finalization. Here the head is mandatory.
- **Finding the final document.** The reader walks the chunk headers, seeking over the data. A 10 GiB payload is
  about 10,000 headers with 1 MiB chunks, but 2.6 million with the 4 KiB chunks of a small device. An optional
  fixed-size footer holding the offset of the last map would make it a single read.
- **Ciphertext raw per chunk, not as one span.** Extracting it means walking the chunks. If a single contiguous
  span matters, the footer option of section 3.5 is the alternative.
- **Work in every implementation.** Writers in Python, C, Rust, Go and the three bindings; a reader in Python only.
  Compatibility fixtures and golden cases to extend.

### 4.5 When the documents of a file disagree

The first map and the last map repeat the same early fields: the uids, the metadata, the cipher layers with their
wrapped keys, and the signature settings. The two copies can differ through a writer bug, a storage fault in one of
them, or an edit by someone with write access to the file. Without a rule, this would be the weakness of the
ambiguous ZIP of section 3.2: a tool reading the first map and a tool reading the last one would show two
different cryptainers for the same file.

Two rules, which belong to the format and are not optional:

1. **One source of truth.** When a file holds several maps, the last one is the cryptainer. No reader uses an
   earlier map of such a file, not even to list its metadata. The first map only serves when it is alone, which is
   the case of an unfinished recording.
2. **Consistency check.** Each map must equal the previous one once the late fields are removed. The late fields
   are `cryptainer_state`, `payload_macs`, `payload_digest_value` and `payload_signature_struct`. From the `STARTED`
   map to the `FINISHED` one, these fields get their values and nothing else changes: the check removes them from
   both trees and compares the rest. From a `FINISHED` map to a later amendment, the only change allowed is the
   addition of missing `payload_signature_struct` fields.

Decision (2026-12-10): a file failing the check is still decrypted, with its last map, and an error entry is added
to the operation report. This is what the decryptor already does for an invalid signature or a metadata mismatch.
The check runs when the file is loaded, so its result has to reach the operation report of the decryption. A
command which validates a cryptainer file reports the same failure.

The check also bounds what an appended map can do: a map changing the keys or the metadata of a cryptainer, instead
of only adding signatures, is reported.

Checks which already exist settle part of the question, whichever map is read:

- **Wrapped keys.** With an `AES_EAX` or `CHACHA20_POLY1305` payload layer, a wrong key fails the MAC check of the
  payload. Of two differing keys, at most one verifies the tag.
- **Metadata.** Each wrapped key struct holds a copy of the metadata, and the decryptor reports a
  `METADATA_INTEGRITY_ERROR` when the cleartext metadata of the cryptainer differs from it
  (`_check_key_struct_metadata()` in `_decryptor.py`).
- **Not covered.** `cryptainer_uid`, `keychain_uid`, the trustee descriptions and the signature settings are
  authenticated by nothing, and the key of a cryptainer with only `AES_CBC` layers has no MAC to confirm it. There,
  a difference shows up at best as a failed decryption, and only the consistency check names it.

The alternative is a tail holding only the late fields:

| | Full document as tail | Delta as tail |
|---|---|---|
| Early fields stored | twice | once |
| Disagreement on early fields | possible, caught by the consistency check | impossible by construction |
| Other mismatch to validate | none beyond the check | a tail not fitting the head (other number of layers or signatures) |
| New document type and serializer in each writer | no | yes |
| Reader | consistency check | merge logic |
| Head damaged on storage | the last map still decrypts | the recording is lost |
| Same bytes as the two-file layout | yes | after a merge |

The full document stays the recommendation: it needs code in the single reader, where the delta needs code in
every writer, and it keeps a second copy of the keys. The delta becomes the better choice if readers other than
wacryptolib are expected, since each of them would have to implement the check, whereas a format in which the
disagreement cannot be written needs no such discipline.

---

## 5. When ZIP is the better choice

One case: a person without the flightbox tools must open the file and see what it holds. If that is a product
requirement, ZIP with the three members of section 3.2 meets all the requirements of section 2 except the seventh
(a truncated file stays readable). The reading side should then use the strict reader described in section 3.2.

---

## 6. Related topic: authentication of finished and partial recordings

A finished cryptainer is already protected, by up to three mechanisms:

| | MAC tag (`payload_macs`) | Digest (`payload_digest_value`) | Signature (`payload_signature_struct`) |
|---|---|---|---|
| Comes from | the payload cipher itself | a hash of the ciphertext or of the plaintext | a trustee signing the digest |
| Who can verify | whoever holds the symmetric key | anyone | anyone with the public key |
| Who can forge | whoever holds the symmetric key | anyone | only the signing trustee |
| Proves | the ciphertext was not altered | nothing on its own | who signed, and when |

`AES_EAX` and `CHACHA20_POLY1305` are authenticated ciphers: with one of them as a payload layer, a modified
ciphertext makes decryption fail ("MAC check failed") without any digest or signature. `AES_CBC` has no tag, and a
modified bit goes unnoticed unless it breaks the final padding.

The tag is what performs this check, and it is a single value for the whole payload. It is computed when encryption
ends, and stored in the document, not appended to the ciphertext (specification §7). Two consequences:

- even a cryptoconf without any signature needs the tail of section 2;
- an unfinished recording has no tag (`payload_macs` is still null), and a prefix of the ciphertext cannot be
  checked against a tag computed over the whole. Without their tag, both ciphers behave as plain stream ciphers:
  flipping a ciphertext bit silently flips the same plaintext bit.

This is why the audit of unfinished cryptainers lists "verifiable partial recordings" as a long-term item. Two
mechanisms exist for it, at different levels:

| | Segmented AEAD | Checkpoint records |
|---|---|---|
| Level | cipher: one tag per segment, inside the ciphertext stream | container: a record between two chunks |
| Content | MAC tag of each segment | running digests at a given ciphertext offset, optionally signed by a device key |
| Who can verify | holders of the decryption keys | anyone trusting the signing key, without decrypting |
| Needs | new cipher algorithms in every implementation | a container with chunked records |
| Impact on the container | none | a new record type |

A chunked container (CBOR sequence, or ZIP with one member per segment) leaves room for checkpoint records. A
container with one contiguous ciphertext span does not. Segmented AEAD is independent of the container choice.

---

## 7. Open questions

1. **OS tools.** Is opening the file with the archive tools of the operating system a real requirement? This decides
   between ZIP and the CBOR sequence.
2. **Checkpoints.** Wanted in the first version, or only a reserved record type for later?
3. **Documents inside the file.** WA-CBOR only, or should builds trimmed to Extended JSON be able to embed their
   documents, for example as text-string items?
4. **Several payloads.** Is one container expected to hold several streams one day (video, audio, GPS track)?

Smaller points, to settle once the direction is chosen: the suffix of the new format, whether the footer of section
4.4 is part of the first version, and the flush and `fsync` policy between chunks.

---

## 8. What was checked, and what was not

Checked in this session:

- The three layouts and the streamed writing path, by reading `_filesystem.py`, `_encryption_pipeline.py`,
  `_encryptor.py`, the encryptor specification (§7 to §9) and the WA-CBOR specification.
- The order of the root keys in both formats, on the fixture pair named in section 1.2.
- That the non-Python specs hold the inline ciphertext in memory, and that the Rust spec rejects a cryptainer
  written before finalization.
- The label of a CBOR sequence file, in the text of RFC 9277 (§2.3 and its example).
- How the MAC tags are produced, stored and verified (`src/wacryptolib/cipher.py`, `_decryptor.py`), and that the
  decryptor compares the cleartext metadata with the copy held in each decrypted key struct.

Not checked:

- The statements about ZIP and TAR come from knowledge of the formats. No file was produced, and no library of any
  language was tried on such files.
- No prototype of the CBOR sequence was written, so the cost of walking chunk headers is an estimate.
- The memory used by the Python CBOR decoder on a large inline ciphertext was not measured.
