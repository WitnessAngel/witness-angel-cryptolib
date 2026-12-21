## ADDED Requirements

### Requirement: Flightbox file creation at the boundary
The native library SHALL offer, through its C ABI and its JNI edge, the creation of a flightbox file encryptor over the Rust library. The creation SHALL return the label and head bytes, each chunk call the bytes of at most one chunk, and finalization the remaining file bytes and the serialized tail, as separate outputs.

#### Scenario: Outputs of a flightbox file encryptor
- **WHEN** a flightbox file encryptor of the C ABI is given two chunks, then finalized
- **THEN** the outputs of the creation, the chunk calls and the finalization, put end to end, are the flightbox file that the Rust library writes for the same randomness and chunks

### Requirement: Commits left to the language layers
The native library SHALL perform no file operation and no commit. Its documentation SHALL name the two outputs after which a language layer commits its destination: the creation output and the finalization output.

#### Scenario: Header documentation
- **WHEN** the generated C header is read
- **THEN** the flightbox file functions state the two commit points, and the library imports no file or sync function of the system

### Requirement: Flightbox parity with the Rust host tools
A test-support build of the native library SHALL produce, under the deterministic generator, the flightbox file bytes that the Rust test driver writes for the same arguments.

#### Scenario: Deterministic flightbox file
- **WHEN** the native crate's tests encrypt a golden flightbox case under the deterministic generator
- **THEN** the bytes equal the file written by the Rust test driver with the same profile, payload, chunk size, seed and time
