## ADDED Requirements

### Requirement: Flightbox file location
Besides the inline and offloaded ciphertexts of requirement "Ciphertext location", the caller SHALL be able to create a cryptainer as a flightbox file: the documents get the offloaded marker, and the label, the head, the ciphertext chunks and the tail are delivered progressively to a caller-provided committing sink, to be stored as `<basename>.flightbox` (capability `flightbox-file-format`). The library SHALL provide the `.flightbox` suffix.

#### Scenario: Flightbox file cryptainer
- **WHEN** a payload is encrypted into a flightbox file, and the host tool writes `rec.flightbox`
- **THEN** no payload file exists, and wacryptolib loads `rec.flightbox` with no finding and decrypts the payload

### Requirement: Committing sink of the Rust library
The `no_std` core crate SHALL take the destination of a flightbox file encryptor as a sink with a write operation and a commit operation, without depending on `std` or on any file API. A failed commit SHALL be reported like a failed write, and leave the encryptor failed.

#### Scenario: Core crate without std
- **WHEN** the core crate is built for a `thumbv7em-none-eabihf` target with only the WA-CBOR feature
- **THEN** the flightbox file creation call is available, and the build pulls no `std` crate

#### Scenario: Failing commit at creation
- **WHEN** the commit of the sink fails after the head is written
- **THEN** the creation returns the sink write failure error kind, and no encryptor

### Requirement: Flightbox file lifecycle enforced by types
The flightbox file encryptor SHALL have the type-enforced lifecycle of the other encryptors: finalization consumes it, so that a chunk after finalization does not compile, and dropping it at any point wipes its secrets without writing a tail.

#### Scenario: Chunk after finalization
- **WHEN** a program calls the chunk operation on a flightbox file encryptor after finalizing its cryptainer
- **THEN** the program does not compile

#### Scenario: Encryptor dropped mid-recording
- **WHEN** a flightbox file encryptor is dropped after two chunk calls
- **THEN** its sink received no write and no commit after the second chunk

### Requirement: Flightbox file output of the host tools
The `wa_flightbox_encrypt_file_cli` of the host tools, in native builds and in the `wasm32-wasip1` build, SHALL accept `--format flightbox` when the build has WA-CBOR. It SHALL write `<basename>.flightbox` through `<basename>.flightbox~`, with the output names, overwrite rules and messages of section 3 of the command-line specification.

#### Scenario: Native and WebAssembly builds
- **WHEN** the native tool and the `wasm32-wasip1` tool encrypt the same payload with `--format flightbox`
- **THEN** each writes `<output>.flightbox` and nothing else, and wacryptolib loads both with no finding and decrypts them

#### Scenario: Leftover recording refused
- **WHEN** only `<output>.flightbox~` exists and the tool is run with `--format flightbox`, without `--force`
- **THEN** it exits with status 1, the error names `<output>.flightbox~`, and the file is unchanged

### Requirement: Flightbox output of the Rust test driver
The `encrypt-cryptainer` subcommand of the Rust test driver SHALL accept `--output-flightbox FILE`, as section 4.5 of the command-line specification states, and write the same bytes as the C test driver for the same arguments.

#### Scenario: Parity with C
- **WHEN** the C and Rust test drivers run `encrypt-cryptainer --output-flightbox` with the same profile, payload, chunk size, seed and time
- **THEN** both files are identical
