## ADDED Requirements

### Requirement: Swift file helper basenames refused by their bytes
The Swift file helper SHALL refuse, with the invalid-argument error and before creating any file, a basename whose normalized form holds the character `/` or the character NUL, whatever characters follow it, combining marks included. It SHALL decide this on the scalars or bytes of the name, not on its grapheme clusters, so that it never writes outside the given directory nor under another name than the one asked.

#### Scenario: Separator followed by a combining mark
- **WHEN** the helper is called in the offloaded or the flightbox layout with the basename `../` followed by U+0301 and `clip`
- **THEN** it throws the invalid-argument error, and neither the given directory nor its parent holds a new file

#### Scenario: NUL followed by a combining mark
- **WHEN** the helper is called with a basename holding a NUL followed by U+0301
- **THEN** it throws the invalid-argument error, and the given directory holds no new file

#### Scenario: Combining mark elsewhere accepted
- **WHEN** the helper is called in the inline layout with the basename `Cafe` followed by U+0301, in Extended JSON
- **THEN** it writes `Café.crypt.json` in the given directory, the name being in NFC

### Requirement: Flightbox suffix stripped by the Swift helper and tool
Besides the `.crypt`, `.crypt.json` and `.crypt.cbor` suffixes of requirements "Swift cryptainer files" and "Swift tool output file names", the Swift file helper and the Swift tool SHALL strip a trailing `.flightbox` suffix of the basename, in any letter case, whatever the chosen format or layout, before appending the suffix of that format. They SHALL strip at most one typed suffix.

#### Scenario: Flightbox suffix stripped by the tool for another format
- **WHEN** the Swift tool is run with the output basename `clip.FLIGHTBOX` and the WA-CBOR format, offloaded
- **THEN** it writes `clip.crypt.cbor` and `clip.crypt.cbor.payload`, and no file whose name holds `.flightbox`

#### Scenario: Flightbox suffix stripped by the helper
- **WHEN** the helper encrypts a payload inline in WA-CBOR with the basename `Clip.FlightBox`
- **THEN** it writes `Clip.crypt.cbor`

### Requirement: Required-reason audit of the Swift sources
The audit of Apple required-reason APIs SHALL search the Swift sources both for the Foundation names and for the C functions of each category called from Swift, and SHALL fail when a category found there is not declared by the privacy manifest. This source audit SHALL be runnable without the native libraries, and the Swift build SHALL run it, with a self-test, on every host.

#### Scenario: C function called from Swift
- **WHEN** a Swift source of the library calls `lstat` and the manifest declares no file timestamp reason
- **THEN** the source audit fails, naming the file, the function and the file timestamp category

#### Scenario: Current sources
- **WHEN** the source audit runs on the Swift sources and manifest of the library
- **THEN** it reports the `lstat` call of the file helper in the file timestamp category, and passes
