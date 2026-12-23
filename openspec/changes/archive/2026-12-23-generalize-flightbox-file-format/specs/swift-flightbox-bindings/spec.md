## ADDED Requirements

### Requirement: Swift flightbox file encryptor
`init(flightboxFile:)` SHALL take either a `FileHandle`, committed with `synchronize()`, or a write closure and a commit closure. It SHALL write the label and head bytes and commit them before it returns, hand over the bytes of each chunk call, and write then commit the remaining bytes at finalization.

#### Scenario: Recording into a file handle
- **WHEN** a Swift program streams a payload into a `FileHandle` through `init(flightboxFile:)`
- **THEN** the handle is synchronized once after the head and once after the tail, and wacryptolib loads the file with no finding

#### Scenario: Commit closure throwing
- **WHEN** the commit closure throws at finalization
- **THEN** `finalizeCryptainer()` throws the sink write failure error, and every later call throws the wrong state error

### Requirement: Swift flightbox files
The Swift file helper SHALL write the flightbox layout by the rules of `flightbox-file-format`, on Apple platforms and on Linux.

#### Scenario: Helper on Linux
- **WHEN** the Swift file helper encrypts a payload in the flightbox layout on Linux
- **THEN** the directory holds `<basename>.flightbox` and no `<basename>.flightbox~`, and wacryptolib decrypts the file

### Requirement: Swift tool writes flightbox files
The Swift `wa_flightbox_encrypt_file_cli` SHALL accept `--format flightbox`, with the output names, overwrite rules and messages of section 3 of the command-line specification.

#### Scenario: Swift tool compared with the Rust tool
- **WHEN** the Swift tool and the Rust tool encrypt the same payload with `--format flightbox`
- **THEN** each writes `<output>.flightbox` only, and wacryptolib loads both with no finding and decrypts them

### Requirement: Golden flightbox cases in Swift
The Swift tests SHALL replay the flightbox golden parity cases byte for byte, under the test-support native library.

#### Scenario: Golden flightbox replay
- **WHEN** the Swift test suite runs the golden parity cases
- **THEN** every flightbox case gives the expected file bytes
