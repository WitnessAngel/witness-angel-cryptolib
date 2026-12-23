## ADDED Requirements

### Requirement: Flightbox file location
Besides the inline and offloaded ciphertexts of requirement "Ciphertext location", the caller SHALL be able to create a cryptainer as a flightbox file: the documents get the offloaded marker, and the label, the head, the ciphertext chunks and the tail are delivered progressively to a caller-provided committing sink, to be stored as `<basename>.flightbox` (capability `flightbox-file-format`). The library SHALL provide the `.flightbox` suffix.

#### Scenario: Flightbox file cryptainer
- **WHEN** a payload is encrypted into a flightbox file, and the host tool writes `rec.flightbox`
- **THEN** no payload file exists, and wacryptolib loads `rec.flightbox` with no finding and decrypts the payload

### Requirement: Committing sink of the C library
The C library SHALL take the destination of a flightbox file encryptor as a sink with a write callback and a commit callback, both required. A commit callback reporting a failure SHALL be handled like a failed write: the sink write failure status, then the failed state of the encryptor.

#### Scenario: Missing commit callback
- **WHEN** a flightbox file encryptor is created with a sink whose commit callback is NULL
- **THEN** the creation fails with the invalid argument status, before any random draw

#### Scenario: Failing commit at finalization
- **WHEN** the commit callback fails after the tail is written
- **THEN** finalization returns the sink write failure status, and every later call returns the wrong state status

### Requirement: Flightbox file framing within the memory budget
The C flightbox file writer SHALL frame chunks without allocating a buffer of the chunk size, and SHALL encode the head and the tail through the existing streaming WA-CBOR writer. Its peak heap use SHALL not depend on the payload size.

#### Scenario: Peak heap of a long recording
- **WHEN** the instrumented allocator of the test driver measures a flightbox file encryption of 1 MiB and one of 64 MiB, both in 4 KiB chunks
- **THEN** both report the same peak of allocated bytes

### Requirement: Flightbox file output of the host tool
The host tool SHALL accept `--format flightbox` in builds that have WA-CBOR. It SHALL then write `<basename>.flightbox` through the temporary file `<basename>.flightbox~`, and no payload file. `--bundle` SHALL have no effect, as section 3 of the command-line specification states.

#### Scenario: Encrypt a file into a flightbox file
- **WHEN** the tool is run with a device profile exported from the compatibility corpus, a payload file, `--format flightbox` and 4096-byte chunks
- **THEN** it writes `<output>.flightbox` and nothing else, prints its path, exits with status 0, and wacryptolib loads the file with no finding and decrypts it

#### Scenario: Typed flightbox suffix normalized
- **WHEN** the tool is run with the output basename `Clip.FLIGHTBOX` and `--format flightbox`
- **THEN** it writes `Clip.flightbox`

#### Scenario: Build without WA-CBOR
- **WHEN** a build with Extended JSON only is run with `--format flightbox`
- **THEN** it prints `Error: this build does not support the flightbox format` and exits with status 1, before reading anything

### Requirement: Existing flightbox outputs of the host tool
Without `--force`, the host tool SHALL refuse an existing `<basename>.flightbox` and an existing `<basename>.flightbox~`. With `--force`, it SHALL replace them, an existing final file being replaced only by the rename of the finished temporary file.

#### Scenario: Leftover recording refused
- **WHEN** only `<output>.flightbox~` exists and the tool is run with `--format flightbox`, without `--force`
- **THEN** it exits with status 1, the error names `<output>.flightbox~` and mentions `--force`, and the file is unchanged

#### Scenario: Failed forced run
- **WHEN** `<output>.flightbox` exists and the tool, run with `--format flightbox` and `--force`, fails while reading the payload
- **THEN** `<output>.flightbox` is unchanged, and no `<output>.flightbox~` is left

### Requirement: Flightbox output of the test driver
The `encrypt-cryptainer` subcommand of the test driver SHALL accept `--output-flightbox FILE` instead of `--output-cryptainer` and `--output-payload`. It SHALL write the flightbox file of the deterministic platform, giving the payload in chunk calls of `--chunk-size` bytes.

#### Scenario: Flightbox output under a seed
- **WHEN** the driver runs `encrypt-cryptainer` with `--output-flightbox`, a seed, a time and a chunk size
- **THEN** it writes the flightbox file, and prints the status, the location and the random call count of an offloaded WA-CBOR run with the same arguments
