## Context

See proposal.md for the motivation. The state this design starts from:

- **The format** is normative in `docs/specifications/flightbox_file_format.md`. wacryptolib is its reference writer (`_encryption_pipeline.py`, `_flightbox_file.py`) and its only reader. Section 11 lists what a writer of another implementation must obtain from its encryptor: the `STARTED` document before any ciphertext, each piece of ciphertext as it is produced, and the `FINISHED` document at finalization. Section 5.1 gives the file rules: the temporary name `~`, the commits, the rename.
- **The ports cannot write it today.** Their encryptors keep the `STARTED` tree private, and only serialize the finished cryptainer:
  - C: `wa_cryptainer_encryptor_write_cryptainer` after `wa_cryptainer_encryptor_finalize_cryptainer`;
  - Rust: `FinishedCryptainer::write_to`;
  - Go: `FinishedCryptainer.WriteTo`.

  Their sinks only write. There is no way to ask for a commit: `wa_output_sink_t` has a single `write` callback, the Rust `OutputSink` trait a single `write`, and Go takes an `io.Writer`.
- **Output pieces depend on internal buffers.** The Rust and C pipelines split each chunk call into internal slices (`payload_processing_slice_size` in Rust), and write each slice's output to the sink separately. So the pieces a sink receives depend on the build, while the ciphertext they form does not.
- **The bindings return bytes.** The TypeScript module, the C ABI and the JNI edge of `wa_flightbox_ffi` return the bytes each call produced. The Java and Swift layers then push them to an `OutputStream`, a closure or a `FileHandle`.
- **The base of this work.** The branch `feature/generalize-flightbox-file-format` starts from the tip of `feature/unify-flightbox-encryptor-apis` (d0aaae9), into which commit 125874a9 of `fix/review-remaining-findings` is merged (the flightbox file format of `add-single-file-cryptainer-format`, and review fixes of the ports). State of the prerequisites at that point (task 0):
  - `add-single-file-cryptainer-format`: 33 of 41 tasks done, not archived. The maintainer has not confirmed the label tag 0x57414353 yet, so task 0.1 stays open: the documents of group 1 name the tag, and no port writes it before it is confirmed.
  - `unify-flightbox-encryptor-apis`: 33 of 35 tasks done (Go task 5.1 and Swift task 8.3 open), and still changing on its own branch. Task 0.2 stays open, and this branch merges its later commits before group 2.
  - `add-java-swift-flightbox-bindings`: 58 of 60 tasks done; `add-swift-flightbox-cli`: 15 of 18 (Linux, CI and parity checks left).
- **The APIs are renamed.** `unify-flightbox-encryptor-apis` (applied before this change) introduces `create_inline` / `create_offloaded`, `finalize_cryptainer`, the `isOffloaded` and `documentFormat` getters, `encryptToFiles`, `normalizeCryptainerBasename` and `cryptainerFileName`. This change adds a third member to each of these families.
- **Format and label final (task 0.1, 2026-12-22).** `add-single-file-cryptainer-format` is not archived yet (`openspec list`: 39/41 tasks, only its IANA request 0.2, set aside by the maintainer, and the test run 9.1 left), but its format specification and its `flightbox-file-format` delta are final: its compatibility generation `2026_flightbox_files` is committed, and the maintainer had the fixtures made with the label tag `0x57414353` of its design D2 without waiting for the IANA request (its task 8.1). The ports write that label.
- **Names extended (task 0.2, 2026-12-22).** `unify-flightbox-encryptor-apis`, `add-java-swift-flightbox-bindings` and `add-swift-flightbox-cli` are applied on dev (not archived yet: unify waits for Go 5.1 and Swift 8.3, the bindings for the CI and iPhone tasks 7.3 and 7.4, the Swift CLI for task 3.1). The names this change extends, each found with grep in `ports/`, with the third member this change adds:
  - creation: C `wa_cryptainer_encryptor_create_inline` / `_create_offloaded` / `_create_flightbox_file`; Rust `CryptainerEncryptor::create_inline` / `create_offloaded` / `create_flightbox_file`; Go `NewInlineEncryptor` / `NewOffloadedEncryptor` / `NewFlightboxFileEncryptor`; TypeScript and Java `createInline` / `createOffloaded` / `createFlightboxFile`; Swift `init(inline:)` / `init(offloaded:)` / `init(flightboxFile:)`;
  - finalization: `wa_cryptainer_encryptor_finalize_cryptainer`, `finalize_cryptainer`, `FinalizeCryptainer`, `finalizeCryptainer`;
  - getters: C `wa_cryptainer_encryptor_get_document_format` and `_is_offloaded`; Rust `document_format()` and `is_offloaded()`; Go `DocumentFormat()` and `IsOffloaded()`; TypeScript `documentFormat` and `isOffloaded`; Java `getDocumentFormat()` and `isOffloaded()`; Swift `documentFormat` and `isOffloaded` (Swift adds `isFlightboxFile`);
  - file helpers (D13): `EncryptToFiles` / `encryptToFiles` in Go, TypeScript, Java and Swift, whose offloaded boolean became the `CryptainerLayout` (Go `FlightboxFileLayout`, TypeScript `layout: "flightboxFile"`, Java `CryptainerLayout.FLIGHTBOX_FILE`, Swift `.flightboxFile`);
  - basename helpers: `NormalizeCryptainerBasename` and `CryptainerFileName` (Go), `normalizeCryptainerBasename` and `cryptainerFileName` (TypeScript, Java), `normalizedCryptainerBasename` and `cryptainerFileName` (Swift), each with a flightbox counterpart `FlightboxFileName` / `flightboxFileName`.
- **The host tools follow one protocol.** `docs/flightbox_specifications/flightbox_cli_specification.md` describes `wa_flightbox_encrypt_file_cli` and `wa_flightbox_test_driver`, and the interop suite (`ports/reimplementations/c-language/tests/interop/`) drives every build through them. The suite compares the `encrypt-cryptainer` outputs byte for byte, and decrypts them with wacryptolib.

## Goals / Non-Goals

**Goals:**

- One writer per tree that holds the algorithm (C, Rust, Go). The bindings reuse the Rust one.
- Flightbox file bytes identical across ports for the same call sequence and randomness, so that the existing parity tests extend to them.
- Bounded memory: no buffer of the chunk size, nor of the payload size, in any writer.
- The shared rules written in `docs/` before any code, so that each tree implements one text.

**Non-Goals:**

- Readers, consistency checks, amendments, or the one-call packing of section 5.2 in the ports.
- Recovery copies kept by helpers or host tools after a failure. Unpacking or repairing `~` files. These stay in wacryptolib.
- Periodic commits during a recording, requested by the writer. A destination may commit more often on its own, since commits do not change the bytes.
- Changes to wacryptolib, to the format, or to its test vectors.

## Decisions

### D1. The writer lives in the libraries, not in the callers

Each library gets a third creation call (`create_flightbox_file`). It writes the label and the head during creation, wraps each ciphertext output in a chunk, and appends the tail at finalization. Inside the library, the flightbox file encryptor is an offloaded WA-CBOR encryptor whose payload sink is a framing adapter, plus two document writes.

Alternative considered: expose the `STARTED` document (a `write_started_cryptainer()` call), and let callers frame chunks and write the documents themselves. Rejected:
- every integrator and every binding would re-implement the framing, the order of writes and the head-equals-reset-tail rule, which are easy to get subtly wrong (a non-shortest header, a chunk after the tail, a head written after the first chunk);
- the parity tests could no longer cover the framing.

The adapter is small, and the library already owns the serializer.

### D2. Destinations that commit

The commits of section 5.1 are requested by the library, at two points:
- at the end of creation, after the label and head;
- at the end of finalization, after the tail.

So the destination type gains a commit operation:

| Tree | Destination |
|---|---|
| C | `wa_flightbox_file_sink_t` with `write` and `commit` callbacks, both required (a NULL one is an invalid argument), separate from `wa_output_sink_t` so that the existing sinks are unchanged |
| Rust | a `CommittingSink: OutputSink` trait with `fn commit(&mut self) -> Result<(), SinkError>`, in the `no_std` core |
| Go | `interface { io.Writer; Sync() error }`, which `*os.File` satisfies |
| Java | a `FlightboxFileOutput` interface (`write`, `commit`), with ready-made outputs over `FileChannel` (`force(true)`) and `FileOutputStream` (its channel) |
| Swift | a `FileHandle` (`synchronize()`), or a write closure and a commit closure |
| TypeScript | none: the bytes are returned to the caller (D7) |

A failed commit is a sink write failure, with the same failed state as a failed write.

Alternative considered: let the caller commit after the creation call and after finalization returns, with no commit operation. Rejected: forgetting the first commit silently loses the wrapped keys on a power cut, which is the very failure the format exists to survive. With the commit in the destination type, the library enforces it. Devices without a meaningful sync (raw flash written through, RAM-backed tests) pass a no-op commit explicitly.

### D3. One chunk per call output, header first

Each chunk call writes at most one chunk, holding all the ciphertext that call produces, and finalization writes at most one more. A CBOR byte string header needs the length up front, and the length of a call's output is known before encrypting:
- a stream layer (`CHACHA20_POLY1305`, `AES_EAX`) outputs as many bytes as it receives;
- an `AES_CBC` layer outputs `floor((remainder + received) / 16) * 16` bytes;
- at finalization, each layer's output is the pending bytes of the layer before it, plus 16 bytes of padding for `AES_CBC`.

So the adapter computes the output length through the layers, writes the shortest header, then lets the slices stream through. A debug assertion, and a check in release builds, compares the bytes written with the announced length; a mismatch is an internal failure that puts the encryptor in the failed state.

This is what wacryptolib does: its `PayloadEncryptionPipeline` writes one output per call.

Alternatives considered:
- One chunk per sink write: simpler, but the bytes would depend on the slice size, so the Rust options and the C build configuration would break parity.
- Buffering a call's output: memory in proportion to the chunk size, which the C library must avoid.

The cost is a header of 1 to 9 bytes per call. Callers giving tiny chunks pay that overhead, which the documentation states; the host tools use 1 MiB by default.

### D4. No extra random draw; the head is the STARTED tree

The flightbox file encryptor generates its cryptainer base exactly as an offloaded WA-CBOR encryptor does, in the same random draw order (encryptor specification §6.8). The head is that `STARTED` tree, encoded in deterministic WA-CBOR. The ports write no signatures, so their late fields at creation are already the reset values of format specification section 7 (`STARTED`, `payload_macs` null, no digest or signature keys). Section 7's reset of the tail thus gives back the head; task 2.1 checks this assumption on each tree before relying on it.

As a result:
- the tail is byte for byte the `.crypt.cbor` document of an offloaded run with the same seed;
- the chunk contents are its `.payload`.

The interop suite turns this into a check between the layouts of a single build, on top of the check between builds.

### D5. Document sizes checked before the first byte

Format specification section 3 caps documents at 16 MiB. At creation, the library encodes the head once into a counting sink, then computes the tail size from it:
- the state text grows by one byte (`STARTED` to `FINISHED`);
- each `payload_macs` grows from null (1 byte) to `{}` (1 byte) or `{"tag": <16 bytes>}` (22 bytes).

If either size exceeds 16 MiB, creation fails with the invalid input category (`INVALID_PROFILE`), before anything is written. Encoding the head twice costs little next to a recording.

### D6. WA-CBOR only, and the document format option

Flightbox documents are WA-CBOR, with WA-CBOR key ciphertexts (`key_ciphertext_format: "cbor"`, as for any WA-CBOR cryptainer of the ports).
- The `document_format` option of the creation accepts the build default or WA-CBOR.
- An explicit Extended JSON is an invalid argument (C, Rust, TypeScript).
- A build without WA-CBOR gives the unsupported-feature status before any random draw.

Choosing WA-CBOR silently would hide a caller's mistake; refusing the build default would make the call fail for no reason in JSON-default builds that have WA-CBOR.

Amended during implementation (pending the maintainer's review, task 10.3): the Go options (zero value), and the default options of Java and Swift, hold Extended JSON itself as their default, so an explicit Extended JSON cannot be told from it there; these creations write WA-CBOR whatever the option holds. The native layers of the bindings take WA-CBOR only (C ABI and JNI refuse any other format; the WebAssembly creation takes no format).

### D7. Bindings: bytes returned, commits by the language layer

The native layers (`wa_flightbox_ffi`, the WebAssembly crate) create the Rust encryptor over a `Vec`-backed committing sink whose `commit` does nothing. They return the bytes gathered by each call:
- the creation returns the label and head;
- each chunk call returns at most one chunk;
- finalization returns the last chunk and the tail, plus the tail alone as the document.

The language layers then do the commits:
- Java and Swift write the creation output to their destination, then commit, before returning the encryptor; they do the same with the finalization output;
- TypeScript exposes `flightboxFileHead` and `remainingFileBytes`, and documents the two commit points.

The Web Streams adapter cannot commit (browsers have no fsync outside OPFS sync access handles), and its documentation says so. The Node.js helper calls `FileHandle.sync()`.

### D8. File layer: temporary name, rename without replacement

The libraries have no file API (C, `no_std` Rust), so the naming rules of section 5.1 belong to:
- the file helpers (`encryptToFiles` in Go, Node.js, Java, Swift);
- the host tools.

Both write `<final>~`, rename it once the tail is committed, then commit the directory on POSIX systems.

- **Helpers never replace.** The temporary file is created exclusively, and the rename refuses an existing target, with the platform's no-replace rename:
  - `renameat2(RENAME_NOREPLACE)` on Linux;
  - `renamex_np(RENAME_EXCL)` on Apple systems;
  - `MoveFileExW` without `MOVEFILE_REPLACE_EXISTING`, with `MOVEFILE_WRITE_THROUGH`, on Windows;
  - elsewhere, `link()` then `unlink()`.

  When none is available (a filesystem without hard links), the helper checks for the target, then renames, and the remaining race is documented.

  On every failure, the helper deletes the temporary file.
- **Host tools without `--force`** behave like the helpers. Both `<final>` and `<final>~` count as existing outputs, as wacryptolib's `encrypt` does.
- **Host tools with `--force`**:
  - delete a leftover `<final>~` (a link is removed, not followed);
  - create the temporary file exclusively;
  - copy the permissions of a replaced regular final file (POSIX);
  - refuse a read-only final file (Windows);
  - rename over the final file (`rename()`, or `MoveFileExW` with `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`).

  The `.tmp-NNN` and `.old-NNN` machinery of CLI specification section 3.6 is not needed: there is a single output, and its rename is atomic.
- **The file is created lazily.** A destination over a path creates its file at the first write, so a creation that fails its checks (D5, D6, profile or metadata) creates no file. This is the "head encoded before the file is created" of section 5.1.

Alternative considered: reuse `.tmp-NNN` names. Rejected: the `~` name is what wacryptolib lists as an unfinished recording, and it is what makes a file of a crashed recording recognizable.

### D9. Command-line surface

- **`wa_flightbox_encrypt_file_cli --format flightbox`**, as in wacryptolib's `flightbox encrypt --format flightbox`:
  - the value is accepted in any letter case; the usage error becomes `Error: unknown format <value> (json, cbor or flightbox)`, and the usage ends with `Formats of this build: json cbor flightbox`;
  - `flightbox` is available exactly when `cbor` is; otherwise the tool fails with `Error: this build does not support the flightbox format`, exit 1;
  - the basename normalization also strips `.flightbox`, which also applies to the other formats, as in wacryptolib;
  - `--bundle` has no effect;
  - stdout gets the flightbox path alone.
- **`build-info`** keeps `document_formats` as it is: `flightbox` is a layout, not a document format, and the suite derives it from `cbor`.
- **`encrypt-cryptainer --output-flightbox FILE`** of the test drivers:
  - it replaces `--output-cryptainer` and `--output-payload` (giving them together is a usage error);
  - `--format`, when given, must be `cbor`;
  - the driver writes the file directly, without `~` nor commits, only when the status is OK, like its other outputs;
  - Java's batch mode carries it unchanged.

### D10. Interoperability checks

New tests in the interop suite, parametrized by build (those with WA-CBOR):

1. byte parity of `--output-flightbox` across every pair of builds, for each corpus profile, with several chunk sizes, including 1 and sizes that are not a multiple of 16;
2. per build: the tail equals the `--output-cryptainer` WA-CBOR output of the same seed, the chunks equal the `--output-payload` output, and the random call counts are equal;
3. wacryptolib's flightbox reader loads each output with no finding, as `FINISHED`, the head equals the reset tail, and decryption gives the payload back;
4. each output, cut at every item boundary before the tail and saved as `x.flightbox~`, loads as `STARTED`, with no finding and a prefix of the ciphertext;
5. the CLI checks of D8 and D9: names, leftover `~`, existing final file with and without `--force`, a failure that leaves no `~`, `--bundle` without effect, JSON-only builds.

The commit points themselves cannot be seen from outside a process. They are tested in each tree, with recording destinations: the order of writes and commits, failing writes and commits at each point.

### D11. Golden parity cases

`ports/bindings/golden_parity_cases/cases.json` gets flightbox cases, generated by the Rust test driver:
- a stream cipher, `AES_CBC`, nested layers, metadata;
- chunk sizes 1, 15, 16, 17 and 4099;
- an empty payload.

Each case gives the expected file in hex (small payloads only), and the freshness check covers them. The TypeScript, Java and Swift replays compare the bytes they assemble with the case.

### D12. Specifications first, in docs/

Task group 1 edits the shared documents, and no port task starts before it is done:

- **`docs/specifications/flightbox_file_format.md`**:
  - status line and sources of truth naming the writer of each port;
  - section 5.1 stating that its naming and commit rules apply to whichever layer owns the file;
  - section 11 rewritten as "Writers of the ports": library writer (D1 to D6), commit points of the bindings (D7), file layer (D8), conformance checks (D10), and what ports need not implement.
- **`docs/flightbox_specifications/flightbox_encryptor_specification.md`**:
  - §7.3 and §9.2 without "only CPython";
  - §10.2 to §10.5 with the flightbox file output of each port, and a "Layouts" row in the table of §10.6;
  - the cross-language API table (from `unify-flightbox-encryptor-apis`) extended;
  - a checklist rule in §11.1 for writers;
  - §12 listing the flightbox interop checks.
- **`docs/flightbox_specifications/flightbox_cli_specification.md`**:
  - sections 3.1 to 3.8 for `--format flightbox`;
  - section 4.5 for `--output-flightbox`;
  - section 6 for the new tests;
  - section 7 for the ports' differences, if any remain.

`ports/bindings/README.md` and `ports/README.md` follow once the API exists.

Group 1 was written on 2026-12-21 (tasks 1.1 to 1.4). The maintainer reviewed it on 2026-12-22 (task 1.5), after groups 2 to 9, together with the comparison with the implementations of task 10.3 (`review_10_3_deviations.md`): each deviation was fixed in the code or written into the documents, as the maintainer decided.

### D13. Helper signature

Unify's `encryptToFiles` selects an offloaded payload "when asked". If that is a boolean, this change replaces it by a three-value layout (`inline`, `offloaded`, `flightboxFile`, in each language's casing). Neither API is published, so there is no deprecation. If unify already uses an enumeration, a value is added.

Checked at unify d0aaae9: all four helpers take a boolean (`offloaded bool` in Go, `offloaded?: boolean` in TypeScript, `boolean offloaded` in Java, `offloaded: Bool` in Swift). It becomes a `CryptainerLayout`:
- Go: `type CryptainerLayout int`, with `InlineLayout`, `OffloadedLayout` and `FlightboxFileLayout`;
- TypeScript: `layout?: "inline" | "offloaded" | "flightboxFile"`, `"inline"` by default; the `offloaded` member is then refused with `INVALID_ARGUMENT`, as unify does for removed options;
- Java: `enum CryptainerLayout { INLINE, OFFLOADED, FLIGHTBOX_FILE }`;
- Swift: `enum CryptainerLayout { case inline, offloaded, flightboxFile }`.

## Risks / Trade-offs

- [A wrong output length prediction would announce a chunk length that the bytes do not match, giving a file whose rest is unreadable] → the release-build check of D3 fails the encryptor instead of writing a bad header. Unit tests cover every layer combination with chunk sizes 0 to 64 and random sizes, and the Rust and C trees get a fuzz target feeding random chunk sequences, checked against the offloaded output.
- [Tiny chunk calls inflate the file by up to 9 bytes per call] → documented in each README and in the format specification. Callers that read small packets (Go `Write` from a network stream) are told to buffer.
- [Two commits per recording leave everything after the head to the system's writeback, so a power cut may lose recent chunks] → this is the format's stated trade-off (section 5.1 asks no commit per chunk). Integrators can commit more often in their destination; the documentation shows how.
- [Not every filesystem renames without replacement, nor creates hard links (FAT on devices, some network shares)] → fallback check-then-rename, with the race documented. Host tools without `--force` keep exclusive creation of the temporary file, which detects most collisions.
- [The order of applied changes: this change extends specs that exist only once `add-single-file-cryptainer-format`, `unify-flightbox-encryptor-apis` and `add-java-swift-flightbox-bindings` are archived] → the proposal states the order. The delta specs here only ADD requirements to these capabilities, so archive merges them whatever the final text of those changes.
- [The "Ciphertext location" requirement of the C and Rust specs still says "between an inline ciphertext and an offloaded one"] → the ADDED "Flightbox file location" requirement extends it explicitly. Rewording the original, which is over the 500-character limit of `--strict`, is left to a change splitting long requirements.
- [The Swift tool and the Swift helper can be checked on Linux only on this machine, not on Apple platforms] → as for `add-swift-flightbox-cli`, the Apple runs stay open tasks, recorded in the Swift README.

## Migration Plan

Additive. Existing calls, files and bytes are unchanged, and no format version moves. Rollback is a revert of the port trees. Files already written stay readable by wacryptolib, which read flightbox files before this change.

## Open Questions

- The exact Java and Swift type names of the committing destinations (`FlightboxFileOutput`, closure labels) can be settled during implementation, within D2. The cross-language table records the result.
- Whether the C fuzz target of D3 runs in CI or only locally follows the existing fuzzers of the C tree.
