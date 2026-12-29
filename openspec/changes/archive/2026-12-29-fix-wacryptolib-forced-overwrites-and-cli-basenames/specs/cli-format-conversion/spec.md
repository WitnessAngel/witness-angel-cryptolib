## ADDED Requirements

### Requirement: Encrypt basename left empty by suffix removal
`flightbox encrypt` SHALL refuse, as a usage error naming the output basename and before creating any file, an empty `-o` value and an `-o` value that leaves an empty name, `.` or `..` once its typed suffix is removed. It SHALL NOT fall back to the input file name in these cases.

#### Scenario: Suffix only
- **WHEN** `flightbox encrypt data.bin -o .crypt` is run, then the same with `-o .crypt.json`, and with `-o .FLIGHTBOX --format cbor`
- **THEN** each run fails with a usage error naming the output basename, and the storage directory holds no `data.bin.crypt.json` nor `data.bin.crypt.cbor`

#### Scenario: Dot names left
- **WHEN** `flightbox encrypt data.bin -o ..crypt` is run, then the same with `-o ...crypt.cbor`
- **THEN** each run fails with a usage error naming the output basename, without a traceback, and no file is created

#### Scenario: Empty value
- **WHEN** `flightbox encrypt data.bin -o ""` is run
- **THEN** it fails with a usage error naming the output basename, and no file is created

### Requirement: Cryptainer commands check the names they are given
`cryptainer decrypt`, `cryptainer delete`, `cryptainer summarize` and `cryptainer validate` SHALL refuse a cryptainer name that is not a file basename (a path, `.`, `..`, a name holding NUL, or a colon on Windows) as a usage error, before touching the storage, and SHALL report a missing or unreadable cryptainer with an error naming it, all without a traceback.

#### Scenario: Path given as a cryptainer name
- **WHEN** `flightbox cryptainer decrypt ../x.crypt.json` is run, then `flightbox cryptainer delete ../x.crypt.json`
- **THEN** each command fails with a usage error naming `../x.crypt.json`, without a traceback, and no file outside the storage directory is read or deleted

#### Scenario: Colon in a cryptainer name on Windows
- **WHEN** `flightbox cryptainer validate ab:c.crypt.json` is run on Windows
- **THEN** it fails with a usage error naming `ab:c.crypt.json`, without a traceback

#### Scenario: Missing cryptainer
- **WHEN** `flightbox cryptainer summarize nope.crypt.json` is run, then `flightbox cryptainer validate nope.crypt.json`, while the storage holds no such file
- **THEN** each command fails with an error naming `nope.crypt.json`, without a traceback

### Requirement: Read-only targets of a forced conversion on Windows
On Windows, `convert-format --force` SHALL refuse a target file or target payload file with the read-only attribute, with an error naming it, before writing any file, and SHALL leave no temporary file in the target directory after any failure.

#### Scenario: Read-only target
- **WHEN** `flightbox convert-format conf.json --force` is run on Windows while `conf.cbor` has the read-only attribute
- **THEN** the command fails with an error naming `conf.cbor`, `conf.cbor` keeps its former bytes, and the directory holds only `conf.json` and `conf.cbor`
