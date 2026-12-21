## MODIFIED Requirements

### Requirement: File naming
The helper SHALL follow the naming rules of sections 7.3, 9 and 11.1 (rule 14) of the encryptor specification: a trailing `.crypt`, `.crypt.json`, `.crypt.cbor` or `.flightbox` suffix of the basename, in any letter case, is stripped, and the lowercase suffix of the chosen format is appended, with `.payload` after it for the payload file, or `.flightbox` for the flightbox layout.

#### Scenario: Suffix stripped
- **WHEN** the basename is `Report.CRYPT.json`
- **THEN** the file is named `Report` followed by the lowercase suffix of the chosen format

#### Scenario: Flightbox suffix stripped
- **WHEN** the basename is `Report.FLIGHTBOX` and the layout is the flightbox file
- **THEN** the file is named `Report.flightbox`

## ADDED Requirements

### Requirement: TypeScript flightbox file encryptor
`createFlightboxFile` SHALL return an encryptor whose `flightboxFileHead` holds the label and head bytes. Its chunk calls SHALL return the bytes of at most one chunk, possibly empty. Its finished cryptainer SHALL hold `remainingFileBytes`, the bytes of the last chunk and the tail, besides the `document`.

#### Scenario: File assembled by the caller
- **WHEN** a program writes `flightboxFileHead`, then the bytes returned by each chunk call, then `remainingFileBytes`, into one file
- **THEN** wacryptolib loads the file with no finding, and decrypts it to the payload

### Requirement: Web Streams adapter for flightbox files
The Web Streams adapter SHALL offer the flightbox layout, its readable side giving the bytes of the file in order, the head first. The documentation SHALL state that the adapter commits nothing, and that a consumer which needs durability commits after the head and after the end of the stream.

#### Scenario: Stream piped to a file
- **WHEN** a payload stream is piped through the adapter in the flightbox layout into a file
- **THEN** the file is a flightbox file that wacryptolib loads with no finding

### Requirement: Node.js flightbox files
The Node.js helper SHALL write the flightbox layout by the rules of `flightbox-file-format`. It writes `<basename>.flightbox~`, syncs it after the head and after the tail, and renames it to `<basename>.flightbox` without replacing any file. It deletes the temporary file on any failure.

#### Scenario: Flightbox file created
- **WHEN** the helper encrypts a payload in the flightbox layout with the basename `Clip.CRYPT`
- **THEN** the directory holds `Clip.flightbox` and no other new file, and wacryptolib decrypts it

#### Scenario: Source failing midway
- **WHEN** reading the payload source fails midway through a flightbox encryption with the helper
- **THEN** the error is thrown, and neither `Clip.flightbox` nor `Clip.flightbox~` exists afterwards

### Requirement: Golden flightbox cases in TypeScript
The TypeScript tests SHALL replay the flightbox golden parity cases byte for byte, under the test-only deterministic generator.

#### Scenario: Golden flightbox replay
- **WHEN** the TypeScript test suite runs the golden parity cases
- **THEN** every flightbox case gives the expected file bytes
