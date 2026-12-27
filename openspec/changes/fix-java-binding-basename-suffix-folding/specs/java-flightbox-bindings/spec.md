## ADDED Requirements

### Requirement: Java basename suffixes
The Java file helpers SHALL strip one trailing `.crypt.json`, `.crypt.cbor`, `.crypt` or `.flightbox` from a basename, after its NFC conversion, whatever the layout. They SHALL match these suffixes folding ASCII letters only: other characters of the basename SHALL NOT prevent the match, and a non-ASCII letter SHALL NOT match an ASCII letter of a suffix. The public normalization helper SHALL return the NFC form of what is left, as in the Go, TypeScript and Swift helpers.

#### Scenario: Non-ASCII letter before the suffix
- **WHEN** the helpers name the files of the basename `İzmir.crypt` (U+0130) in WA-CBOR
- **THEN** the cryptainer file is `İzmir.crypt.cbor`, its payload file `İzmir.crypt.cbor.payload`, and the flightbox file `İzmir.flightbox`

#### Scenario: Flightbox suffix stripped for a cryptainer
- **WHEN** the helpers name the cryptainer file of the basename `Clip.FLIGHTBOX` in WA-CBOR
- **THEN** it is `Clip.crypt.cbor`

#### Scenario: Non-ASCII letter inside a suffix
- **WHEN** the basename `Clip.FLİGHTBOX`, whose `İ` is U+0130, is normalized
- **THEN** it is unchanged

#### Scenario: Normalized basename in NFC
- **WHEN** the basename `Cafe` followed by U+0301 and `.crypt` is normalized
- **THEN** the result is `Café`, with U+00E9
