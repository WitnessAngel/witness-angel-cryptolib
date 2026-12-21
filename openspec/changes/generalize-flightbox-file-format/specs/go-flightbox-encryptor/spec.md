## MODIFIED Requirements

### Requirement: Ciphertext location
When creating a cryptainer, the caller SHALL choose among an inline ciphertext, an offloaded one and a flightbox file. With an inline ciphertext, the cryptainer gets `{"ciphertext_location": "inline", "ciphertext_value": <bytes>}`, and the whole ciphertext is held in memory until serialization.

#### Scenario: Inline cryptainer
- **WHEN** a 255-byte payload is encrypted with an inline ciphertext, once in each document format
- **THEN** the Extended JSON cryptainer embeds the ciphertext as a `$binary` value, the WA-CBOR one as a byte string, and wacryptolib decrypts both

#### Scenario: Flightbox file cryptainer
- **WHEN** a payload is encrypted into a flightbox file, and the host tool writes `rec.flightbox`
- **THEN** no payload file exists, and wacryptolib loads `rec.flightbox` with no finding and decrypts the payload

## ADDED Requirements

### Requirement: Flightbox file destination in Go
The flightbox file encryptor SHALL write to a destination that implements `io.Writer` and `Sync() error`, so that an `*os.File` is one. A `Sync` error SHALL be reported like a failed write, and leave the encryptor failed.

#### Scenario: File as destination
- **WHEN** a program passes an `*os.File` to `NewFlightboxFileEncryptor`, writes a payload and finalizes the cryptainer
- **THEN** the file holds a flightbox file that wacryptolib loads with no finding

#### Scenario: Sync failure
- **WHEN** the destination's `Sync` returns an error at finalization
- **THEN** `FinalizeCryptainer` returns the sink write failure error, and every later call returns the wrong state error

### Requirement: Go flightbox file helper
The public file helper of the Go library SHALL write the flightbox layout with the rules of `flightbox-file-format`: temporary file `~` created exclusively, commit after the head and after the tail, rename without replacing an existing file, directory sync on POSIX systems, and deletion of the temporary file on failure.

#### Scenario: Rename without replacement
- **WHEN** `clip.flightbox` is created by another process while the helper writes `clip.flightbox~`
- **THEN** the helper returns an error matching `fs.ErrExist`, the other file is unchanged, and `clip.flightbox~` is deleted

### Requirement: Flightbox file output of the Go host tools
The Go `wa_flightbox_encrypt_file_cli` SHALL accept `--format flightbox`, and the `encrypt-cryptainer` subcommand of its test driver `--output-flightbox FILE`, as sections 3 and 4.5 of the command-line specification state.

#### Scenario: Encrypt a file into a flightbox file
- **WHEN** the Go tool is run with a corpus device profile, a payload file and `--format flightbox`
- **THEN** it writes `<output>.flightbox` and nothing else, and wacryptolib loads it with no finding and decrypts it

#### Scenario: Parity with C and Rust
- **WHEN** the C, Rust and Go test drivers run `encrypt-cryptainer --output-flightbox` with the same arguments
- **THEN** the three files are identical
