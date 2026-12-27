## ADDED Requirements

### Requirement: CLI reads cryptoconfs, cryptainers and converted documents strictly
Every CLI command reading a cryptoconf or a cryptainer in Extended JSON, and `convert-format` reading any Extended JSON
source, SHALL apply the strict Extended JSON reading rules. A refused document SHALL be reported with an error message
naming the file and the duplicate key or the refused constant, and a non-zero exit status, before any output file is
written.

#### Scenario: Cryptoconf with a duplicate key
- **WHEN** `flightbox cryptoconf validate conf.json` is run on a cryptoconf whose root object holds
  `payload_cipher_layers` twice
- **THEN** the command fails with a usage error naming `conf.json` and `payload_cipher_layers`, without a traceback

#### Scenario: Encryption with a refused cryptoconf
- **WHEN** `flightbox encrypt video.mp4 -c conf.json` is run on a cryptoconf holding a bare `NaN`
- **THEN** the command fails with a usage error naming `conf.json` and `NaN`, and no cryptainer is written

#### Scenario: Conversion of a document with a duplicate key
- **WHEN** `flightbox convert-format meta.json -o meta.cbor` is run on an Extended JSON document holding a key twice,
  whatever its kind
- **THEN** the command fails with an error naming `meta.json` and the key, and `meta.cbor` does not exist afterwards

### Requirement: Cryptainer commands report unparseable cryptainers
`cryptainer validate`, `cryptainer summarize` and `cryptainer decrypt` SHALL report a cryptainer file that can't be
parsed, because it is malformed Extended JSON or WA-CBOR or is refused by the strict reading rules, with an error message
naming the cryptainer and the reason, and a non-zero exit status, without a traceback.

#### Scenario: Validation of a truncated cryptainer
- **WHEN** `flightbox cryptainer validate x.crypt.json` is run on a truncated Extended JSON file
- **THEN** the command fails with an error stating that `x.crypt.json` is invalid, without a traceback

#### Scenario: Summary of a cryptainer with a duplicate key
- **WHEN** `flightbox cryptainer summarize x.crypt.json` is run on a cryptainer whose root object holds
  `cryptainer_uid` twice
- **THEN** the command fails with an error naming `x.crypt.json` and `cryptainer_uid`, and prints no summary
