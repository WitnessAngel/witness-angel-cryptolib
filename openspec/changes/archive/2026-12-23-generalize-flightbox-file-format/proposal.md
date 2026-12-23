## Why

The flightbox file (`<basename>.flightbox`, specified in `docs/specifications/flightbox_file_format.md` by the change `add-single-file-cryptainer-format`) keeps a recording in one append-only file. Its wrapped keys are on the storage device before the first byte of ciphertext, so a recording cut by a crash or a power loss stays decryptable up to the last chunk written. Only wacryptolib writes it today. Yet the devices that need it most are those that run the ports: microcontrollers on the C or Rust library, gateways on Go, phones and browsers on the bindings. Section 11 of the format specification already says what these writers need; this change gives them one.

The ports only encrypt: wacryptolib is the one reader of cryptainers. So each port needs a writer only, plus the checks that wacryptolib reads its files without any finding. The shared rules come first, in the specifications of `docs/`: the format specification, the encryptor specification and the command-line specification. Seven trees implement them; written down once, the rules keep the ports from drifting apart, as their APIs did before `unify-flightbox-encryptor-apis`.

## What Changes

- **Common specifications first** (`docs/`), before any port code:
  - `docs/specifications/flightbox_file_format.md`: section 11 becomes the normative writer profile of the ports:
    - the writer is in the library, writing to a sink that the caller commits to the storage device at two points;
    - one chunk per output of a chunk call and of finalization, so that the bytes do not depend on internal buffer sizes;
    - the size check of the head and the tail before anything is written;
    - the equivalence with the offloaded two-file layout;
    - who names the files `~` and renames them: the file layer, not the `no_std` library.
  - The sources of truth and the status lines name every writer.
  - `docs/flightbox_specifications/flightbox_encryptor_specification.md`:
    - sections 7.3 and 9.2 no longer say that only CPython writes flightbox files;
    - every port profile of section 10 gets the flightbox file output, with a row in the table of section 10.6;
    - the cross-language API table that `unify-flightbox-encryptor-apis` adds gets the new calls;
    - the checklist of section 11 and the interoperability checks of section 12 cover flightbox files.
  - `docs/flightbox_specifications/flightbox_cli_specification.md`:
    - `wa_flightbox_encrypt_file_cli --format flightbox`: output names, existing and leftover `~` files, `--force`, order of operations, messages;
    - `wa_flightbox_test_driver encrypt-cryptainer --output-flightbox`;
    - the checks of the interoperability suite.
- **A third creation call** in every port, next to the inline and offloaded calls of `unify-flightbox-encryptor-apis`: `create_flightbox_file`, spelled `wa_cryptainer_encryptor_create_flightbox_file` in C, `NewFlightboxFileEncryptor` in Go, `createFlightboxFile` in TypeScript and Java, and `init(flightboxFile:)` in Swift.
  - The encryptor writes the label and the `STARTED` head, then asks the destination to commit them.
  - It then writes each piece of ciphertext as one chunk, and at finalization the `FINISHED` tail, which it commits too.
  - Documents are WA-CBOR. A build without WA-CBOR refuses the call with the unsupported-feature status.
  - No extra random draw: under the same randomness, the tail is byte for byte the `.crypt.cbor` document of an offloaded encryptor, and the chunks hold its `.payload` bytes.
- **Destinations that commit.** A sink with a commit operation in C, Rust and Go. A commit point given to the caller in the bindings, whose native layers return bytes: the creation output, then the finalization output.
- **New common members**:
  - `isFlightboxFile` on encryptors;
  - the constants `.flightbox` and `~`;
  - `flightboxFileName` next to `cryptainerFileName`;
  - `.flightbox` among the suffixes that `normalizeCryptainerBasename` strips;
  - a flightbox layout in the `encryptToFiles` helpers of Go, TypeScript (Node.js), Java and Swift. The helpers write `<basename>.flightbox~`, commit it, rename it to `<basename>.flightbox` without replacing any file, and delete the temporary file when they fail.
- **Host tools**:
  - `--format flightbox` in the `wa_flightbox_encrypt_file_cli` of C, Rust (native and `wasm32-wasip1`), Go, Java and Swift;
  - `--output-flightbox` in the `encrypt-cryptainer` subcommand of every test driver;
  - new tests in the interoperability suite: byte parity of flightbox outputs between every pair of builds; the tail and the chunks of each build equal to its own offloaded output; zero findings and successful decryption by wacryptolib; leftover `~` files; files cut at every item boundary that still load.
- **Golden parity cases**: flightbox cases, which the TypeScript, Java and Swift bindings reproduce byte for byte.
- Unchanged: the format itself (label, grammar, reading rules, test vectors of section 12), wacryptolib's reader and writer, the cryptainer bytes of the inline and offloaded layouts, every existing call. The ports implement neither reading, nor the one-call packing of section 5.2, nor amendments.

Out of scope:
- The MicroPython port. It implements step 1 only, so it has no ciphertext to stream. It gets the writer of this profile when it gains steps 2 and 3.
- Reading or checking flightbox files in the ports. Recovery of `~` files. Keeping a recovery copy when a helper or a host tool fails. Python stays the tool for these.
- A `flightbox` value for the document format setting: flightbox files stay a layout of WA-CBOR documents.

## Capabilities

### New Capabilities

None. The writer rules shared by the ports extend `flightbox-file-format`.

### Modified Capabilities

- `flightbox-file-format` (introduced by `add-single-file-cryptainer-format`): writer rules for the ports. The library writes to a committing sink, one chunk per output, size checks before writing, no extra random draw, equivalence with the offloaded layout, deterministic bytes, file naming by the file layer.
- `flightbox-encryptor-api` (introduced by `unify-flightbox-encryptor-apis`): the flightbox file creation call in each language, `isFlightboxFile`, the suffix constants, the flightbox layout of the file and basename helpers.
- `c-flightbox-encryptor`: a "Flightbox file location" next to "Ciphertext location", which is left as it is (a MODIFIED copy of its 708-character text would fail `openspec validate --strict`). New requirements for the committing sink, the memory budget, the host tool output and the test driver output.
- `rust-flightbox-encryptor`: likewise. The `no_std` core gets the writer and the committing sink trait, with the type-enforced lifecycle. The host tools, `wasm32-wasip1` build included, get the options.
- `go-flightbox-encryptor`: "Ciphertext location" (MODIFIED) lists the flightbox file. The destination is an `io.Writer` with `Sync() error`, the public file helper gets the flightbox layout, and the host tools get the options.
- `rust-flightbox-wasm`: flightbox file bytes returned by each call, and the commit points.
- `typescript-flightbox-bindings`: `createFlightboxFile`, the Web Streams adapter and the Node.js helper for flightbox files. "File naming" strips `.flightbox`.
- `rust-flightbox-ffi` (introduced by `add-java-swift-flightbox-bindings`): the C ABI and JNI creation entry point, and the commit points.
- `java-flightbox-bindings` (introduced by `add-java-swift-flightbox-bindings`): `createFlightboxFile` with a committing output, the file helper, the host tools.
- `swift-flightbox-bindings` (introduced by `add-java-swift-flightbox-bindings` and `add-swift-flightbox-cli`): `init(flightboxFile:)`, the file helper, the Swift tool.

No delta for:
- `cryptainer-file-naming`, `cli-format-conversion`, `cli-overwrite-protection`, `cbor-document-format`, `key-ciphertext-format`: wacryptolib and its CLI do not change.
- `compatibility-fixtures`: no fixture is generated from the ports. Their files are checked by the interoperability suite, under the deterministic generator.

## Impact

- Ordering: apply after:
  - `add-single-file-cryptainer-format` is archived (it introduces `flightbox-file-format` and the format specification);
  - `unify-flightbox-encryptor-apis` is applied (it introduces `flightbox-encryptor-api` and the creation call names this change extends), which itself waits for `add-java-swift-flightbox-bindings`;
  - `add-swift-flightbox-cli` (the Swift tool).

  Task group 1 (the specifications of `docs/`) only needs the first one, and comes before every other group.
- Docs: `docs/specifications/flightbox_file_format.md`, `docs/flightbox_specifications/flightbox_encryptor_specification.md`, `docs/flightbox_specifications/flightbox_cli_specification.md`, `ports/README.md`, `ports/bindings/README.md`, the README of each port, the CHANGELOG.
- C (`ports/reimplementations/c-language/`): the encryptor header and sources (creation call, committing sink, chunk framing, size check), the two tools, the unit tests, a fuzz target of the framing.
- Rust (`ports/reimplementations/rust/`): `wa_flightbox` (committing sink trait, creation call, framing), the host tools, the conformance crate, the footprint probe.
- Go (`ports/reimplementations/go/`): `flightbox/` (creation function, file helper), `cmd/`, the tests.
- Bindings:
  - `ports/bindings/native_rust_ffi/`: C ABI and JNI entry points, regenerated header;
  - `ports/bindings/typescript/`: Rust glue, TypeScript layer, Web Streams and Node.js helpers;
  - `ports/bindings/java/`: library, file helper, host tools, Android test app;
  - `ports/bindings/swift/`: library, file helper, `host_tools`;
  - `ports/bindings/golden_parity_cases/`: new cases and generator.
- Interop suite: `ports/reimplementations/c-language/tests/interop/`, which loads the outputs with wacryptolib's flightbox reader.
- CPython: no change to `src/`. The suite and the decryption check of binding outputs (`ports/bindings/tests/`) use its reader.
- Dependencies: none added.
- Footprint: the framing adds code to the C and Rust libraries, in every build since all features are compiled in. The size tables of their READMEs are measured again.
