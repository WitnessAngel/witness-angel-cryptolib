## ADDED Requirements

### Requirement: Flightbox file writers in the ports
The C, Rust and Go libraries, and the TypeScript, Java and Swift bindings over the Rust library, SHALL each stream cryptainers into flightbox files, by the writer rules of section 11 of the format specification. A finished file written by any of them SHALL load in wacryptolib without any finding, and decrypt to the payload.

#### Scenario: Finished file of each port
- **WHEN** each port streams a payload into a flightbox file, with a device profile exported from the compatibility corpus and chunks of 4096 bytes
- **THEN** wacryptolib loads each file with no finding, as a `FINISHED` cryptainer, and decrypts it to the payload with the corpus keystore pool

### Requirement: Head committed before any ciphertext
A port writer SHALL write the label and the head to its destination, then request a commit of the destination to the storage device, all during the creation of the encryptor, so before it accepts any payload chunk. A failure of this write or commit SHALL fail the creation.

#### Scenario: Order of the destination events
- **WHEN** a recording destination logs every write and commit while a payload is streamed in three chunks into a flightbox file
- **THEN** the log starts with the writes of the label and the head followed by a commit, all before the creation call returns

#### Scenario: Commit failure at creation
- **WHEN** the destination fails the first commit
- **THEN** the creation fails with the sink write failure category, and no encryptor is returned

### Requirement: Tail committed at finalization
At finalization, a port writer SHALL write the last chunk, if any, and the tail, then request a commit of the destination. It SHALL request no commit between the first chunk and the tail.

#### Scenario: Commits of a recording
- **WHEN** a recording destination logs the events of a payload streamed in three chunks, then finalized
- **THEN** it holds exactly two commits: one after the head, and one after the tail as the last event

### Requirement: One chunk per output
Each chunk call and the finalization of a port writer SHALL write at most one chunk: all the ciphertext produced by that call, and no chunk when it produces none. The chunk header SHALL be in its shortest form, and written before the chunk content, so that the writer holds no buffer of the chunk size.

#### Scenario: Block cipher outputs
- **WHEN** a payload is given to a flightbox file encryptor with a single `AES_CBC` payload layer, in chunk calls of 1, 15, 16 and 17 bytes, then finalized
- **THEN** the file holds four chunks of 16 bytes each: the call of 1 byte gives none, the next three calls give one each, and the finalization gives the padded last block

#### Scenario: Internal buffer sizes do not change the bytes
- **WHEN** the same payload is streamed with the same chunk calls by the Rust library with two different payload processing slice sizes
- **THEN** both flightbox files are identical

### Requirement: Equivalence with the offloaded layout
A flightbox file encryptor SHALL draw the same random bytes and clock values as an offloaded encryptor in the WA-CBOR format. With the same profile, metadata, randomness, clock and chunk calls, its tail SHALL be the bytes of the offloaded cryptainer document, and the concatenation of its chunks the offloaded payload ciphertext.

#### Scenario: Same seed, both layouts
- **WHEN** a test driver encrypts a payload under the same seed and time once into a flightbox file, and once offloaded in WA-CBOR
- **THEN** the tail of the flightbox file equals the `.crypt.cbor` output, the chunk contents put end to end equal the `.payload` output, and both runs report the same random call count

### Requirement: Head derived from the tail
The head written by a port writer SHALL equal the tail with its late fields reset, as section 7 of the format specification defines, so that the consistency check gives no finding.

#### Scenario: Head of a finished file
- **WHEN** the late fields of the tail of a port-written file are reset, and the result is encoded in deterministic WA-CBOR
- **THEN** it equals the bytes of the head of the file

### Requirement: Recording interrupted before finalization
The bytes that a port writer has written before finalization SHALL form a loadable flightbox file. Its cryptainer is the `STARTED` head, with the ciphertext of the chunks written so far.

#### Scenario: Interrupted recording
- **WHEN** a recording is abandoned after five chunk calls, and the bytes of its destination are saved as `x.flightbox~`
- **THEN** wacryptolib loads it with no finding, as a `STARTED` cryptainer whose ciphertext is a prefix of the offloaded payload ciphertext of the same seed

### Requirement: Size of the documents checked before writing
A port writer SHALL refuse, during creation and before it writes to its destination, a cryptainer whose head or tail would need more than 16 MiB. It SHALL report the invalid input category.

#### Scenario: Oversized metadata
- **WHEN** a flightbox file encryptor is created with metadata holding a byte string of 16 MiB
- **THEN** the creation fails with the invalid input category, and the destination received no byte

### Requirement: WA-CBOR documents only
A flightbox file encryptor SHALL write WA-CBOR documents and WA-CBOR key ciphertexts, whatever the default document format of the build. A build without WA-CBOR SHALL refuse its creation with the unsupported-feature category, before any random draw.

#### Scenario: Extended JSON-only build
- **WHEN** a C library built with Extended JSON only is asked for a flightbox file encryptor
- **THEN** the creation fails with the unsupported-feature status, no random byte is drawn, and the destination received no byte

### Requirement: Nothing written after a failure
After a write or commit of its destination has failed, or a chunk call has failed, a port writer SHALL write nothing more to the destination, and SHALL NOT write a tail.

#### Scenario: Destination failing mid-recording
- **WHEN** the destination fails the write of the third chunk, and the caller then calls finalization
- **THEN** finalization fails with the wrong-state category, and the destination received no write and no commit after the failed one

### Requirement: Temporary name of port-written files
The file helpers and host tools of the ports SHALL write a flightbox file under its final name followed by `~`. They SHALL rename it to its final name only after the commit of the tail, then commit the directory where the system allows it.

#### Scenario: File during and after a recording
- **WHEN** a host tool streams a payload into `clip.flightbox`, and its directory is listed during the encryption, then after
- **THEN** the first listing shows `clip.flightbox~` and no `clip.flightbox`, and the second listing shows `clip.flightbox` and no `clip.flightbox~`

### Requirement: No leftover file after a failure
When a file helper or a host tool of a port fails, or is given up, while writing a flightbox file, it SHALL delete the temporary file, and leave an existing file of the final name untouched.

#### Scenario: Unreadable payload source
- **WHEN** the payload source fails midway through a recording written by a file helper, while an older `clip.flightbox` exists
- **THEN** the helper reports the error, `clip.flightbox~` does not exist, and `clip.flightbox` holds its former bytes

### Requirement: Same bytes in every port
Under the deterministic platform of the test drivers, every port SHALL write the same flightbox file bytes for the same profile, metadata, payload, chunk size, seed and time.

#### Scenario: Parity across builds
- **WHEN** the interoperability suite runs `encrypt-cryptainer --output-flightbox` with the same arguments on every build that has WA-CBOR
- **THEN** all the files are identical

### Requirement: Normative writer profile of the ports
Section 11 of the format specification SHALL state the writer rules that this capability requires of the ports, and list the writer of each port. Its status, its sources of truth and section 7.3 of the encryptor specification SHALL no longer say that only CPython writes flightbox files.

#### Scenario: Specification read by a port author
- **WHEN** an author reads section 11 of the format specification to add a writer to a new port
- **THEN** it gives the commit points, the chunk rule, the size check, the WA-CBOR rule, the equivalence with the offloaded layout and the naming rules of the file layer, and names the writers of C, Rust, Go and the bindings
