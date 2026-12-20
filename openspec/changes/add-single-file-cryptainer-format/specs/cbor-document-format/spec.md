## ADDED Requirements

### Requirement: Document format detected from the content
When reading a document file whose name ends with none of the extensions `.json`, `.crypt` and `.cbor`, or a stream without a name, the system SHALL detect the format from the first significant byte: after an optional UTF-8 byte order mark and JSON whitespace, `{` or `[` means Extended JSON; a first byte in the range 0x80-0xBF (CBOR array or map), or the tag 55799 prefix `D9 D9 F7`, means WA-CBOR; anything else is an error.

#### Scenario: Unrecognized first byte
- **WHEN** a document piped to a command reading the cryptoconf from STDIN starts, after a UTF-8 byte order mark and JSON whitespace, with the byte `x`
- **THEN** reading fails with an error, the format being neither Extended JSON nor WA-CBOR

### Requirement: Flightbox files are not documents
A flightbox file is not a document: a name ending with `.flightbox`, or content starting with the flightbox label, SHALL be refused by document reading with an error stating that the file is a flightbox file.

#### Scenario: Flightbox file read as a document
- **WHEN** a flightbox file renamed `x.cbor` is read as a document, or a flightbox file is piped to a command reading a cryptoconf from STDIN
- **THEN** reading fails with an error stating that the content is a flightbox file, not a document

### Requirement: Document file writing format
When writing a document file, the system SHALL use the format explicitly requested, or else the format given by a `.json` or `.cbor` extension, matched in any letter case, and SHALL write the file at the exact path given. An explicit format contradicting that extension, or the absence of both, SHALL raise an error, and nothing SHALL be written.

#### Scenario: Explicit format contradicting the extension
- **WHEN** a document is written to `conf.json` with WA-CBOR as the explicitly requested format
- **THEN** an error is raised, and nothing is written

## MODIFIED Requirements

### Requirement: Document file format recognition
When reading a document file, the system SHALL determine its format from its name: names ending with `.json` or with the legacy cryptainer suffix `.crypt` are Extended JSON, and names ending with `.cbor` are WA-CBOR, these extensions being matched in any letter case, on every platform. A file whose content contradicts the format given by its name SHALL be refused with an error naming the file and both formats.

#### Scenario: Corpus asset without format extension
- **WHEN** an Extended JSON cryptoconf named `01_simple.cryptoconf` is read
- **THEN** it is detected and loaded as Extended JSON

#### Scenario: Extension in another letter case
- **WHEN** an Extended JSON cryptoconf named `CONF.JSON` is read
- **THEN** it is loaded as Extended JSON, as given by its extension, on every platform

#### Scenario: CBOR read from STDIN
- **WHEN** a WA-CBOR cryptoconf is piped to a command reading the cryptoconf from STDIN
- **THEN** it is detected and loaded as WA-CBOR

#### Scenario: Mislabeled file refused
- **WHEN** a file named `conf.json` contains WA-CBOR bytes
- **THEN** reading it fails with an error naming the file, the format expected from its name and the format detected
