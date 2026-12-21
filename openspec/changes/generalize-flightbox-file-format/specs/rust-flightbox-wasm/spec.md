## ADDED Requirements

### Requirement: Flightbox file output
For a flightbox file, the creation SHALL return the label and head bytes, each chunk call the bytes of at most one chunk, and finalization the remaining file bytes (the last chunk, if any, and the tail) and the serialized tail as two separate byte sequences. Their concatenation, in call order, SHALL be the flightbox file that the Rust library writes to its sink.

#### Scenario: Chunked flightbox output
- **WHEN** a payload is fed in chunks of 1, 15, 16, 17 and 4099 bytes to a flightbox file encryptor with an `AES_CBC` payload layer, under deterministic randomness
- **THEN** the bytes returned by the creation, the chunk calls and the finalization, put end to end, equal the flightbox file that the Rust library writes for the same randomness and chunks

### Requirement: Commit points of the module
The module SHALL leave every commit to its caller. The JavaScript layer SHALL document the two commit points: after the bytes returned by the creation, and after those returned by finalization.

#### Scenario: No commit inside the module
- **WHEN** a flightbox file is encrypted through the module
- **THEN** no caller-supplied JavaScript code is called, and the creation and finalization outputs are the only places where the documentation asks for a commit

### Requirement: Flightbox output in the 32-bit interoperability build
The `wasm32-wasip1` build of the Rust host tools SHALL pass the flightbox tests of the interoperability suite, its files being identical to those of the native builds.

#### Scenario: 32-bit parity
- **WHEN** the interoperability suite runs `encrypt-cryptainer --output-flightbox` on the native Rust build and on the `wasm32-wasip1` build
- **THEN** both files are identical
