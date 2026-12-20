## ADDED Requirements

### Requirement: Output files protected from overwriting
The protection of existing output files SHALL apply to the `encrypt` cryptainer files, the `cryptainer decrypt` output file, the `cryptoconf generate-simple` output file, and the `convert-format` target file and target payload file (a packed flightbox file has no payload file, but its temporary file `<target>~` is a target file, as for `encrypt`).

#### Scenario: Packing into an existing flightbox file is refused
- **WHEN** `flightbox convert-format x.crypt.cbor -o x.flightbox` is run and `x.flightbox` already exists
- **THEN** the command fails with an error naming `x.flightbox` and mentioning `--force`, and `x.flightbox` is unchanged

#### Scenario: A leftover unfinished recording blocks packing
- **WHEN** `flightbox convert-format x.crypt.cbor -o x.flightbox` is run and only `x.flightbox~` exists
- **THEN** the command fails with an error naming `x.flightbox~` and mentioning `--force`, this file is unchanged, and no `x.flightbox` is created

#### Scenario: Unpacking over an existing payload file is refused
- **WHEN** `flightbox convert-format x.flightbox` is run while `x.crypt.cbor` is absent but `x.crypt.cbor.payload` exists
- **THEN** the command fails with an error naming `x.crypt.cbor.payload`, and no file is written

### Requirement: Target files of encrypt
The target files of `encrypt`, protected from overwriting, SHALL be the cryptainer named with the suffix of the requested format, `<basename>.crypt.json` or `<basename>.crypt.cbor` with its offloaded payload file, or `<basename>.flightbox` with its temporary file `<basename>.flightbox~`.

#### Scenario: Encrypting over an existing flightbox file is refused
- **WHEN** `flightbox encrypt <file> -o report --format flightbox` is run and `report.flightbox` already exists in the cryptainer storage
- **THEN** the command fails with an error naming `report.flightbox` and mentioning `--force`, and `report.flightbox` is unchanged

#### Scenario: A leftover unfinished recording blocks encryption
- **WHEN** `flightbox encrypt <file> -o report --format flightbox` is run and only `report.flightbox~` exists in the cryptainer storage
- **THEN** the command fails with an error naming `report.flightbox~`, this file is unchanged, and no `report.flightbox` is created

### Requirement: Cryptainers in another format do not block encrypt
A cryptainer with the same basename in another format (legacy `<basename>.crypt`, or another of `.crypt.json`, `.crypt.cbor` and `.flightbox`) is not a target file of `encrypt`, and SHALL NOT block it.

#### Scenario: A CBOR cryptainer does not block a flightbox file
- **WHEN** `flightbox encrypt <file> -o report --format flightbox` is run and the cryptainer storage holds `report.crypt.cbor` and `report.crypt.cbor.payload`, but no `report.flightbox` nor `report.flightbox~`
- **THEN** the command succeeds with a warning naming `report.crypt.cbor`, and both existing files are unchanged

## MODIFIED Requirements

### Requirement: Existing output files are never overwritten by default
A `flightbox` command that writes a file to disk SHALL NOT overwrite an existing file unless `--force` was given to that command. If a target file already exists, the command SHALL exit with a non-zero status and print an error on stderr that names the blocking path and mentions `--force`. The existing file SHALL be left unmodified, and no other output file of the command SHALL be created or modified.

#### Scenario: Decrypting next to the original file is refused
- **WHEN** `flightbox cryptainer decrypt video.mp4.crypt` is run without `-o`, in a directory that already contains `video.mp4`
- **THEN** the command fails with an error naming `video.mp4` and mentioning `--force`
- **AND** the content of `video.mp4` is unchanged

#### Scenario: Decrypting to an existing explicit output file is refused
- **WHEN** `flightbox cryptainer decrypt <name>.crypt -o out.bin` is run and `out.bin` already exists
- **THEN** the command fails with an error naming `out.bin`, and `out.bin` is unchanged

#### Scenario: Encrypting over an existing cryptainer is refused
- **WHEN** `flightbox encrypt <file> -o report` is run and `report.crypt.json` already exists in the cryptainer storage
- **THEN** the command fails with an error naming `report.crypt.json`
- **AND** both `report.crypt.json` and `report.crypt.json.payload` are unchanged

#### Scenario: Encrypting over an existing CBOR cryptainer is refused
- **WHEN** `flightbox encrypt <file> -o report --format cbor` is run and `report.crypt.cbor` already exists in the cryptainer storage
- **THEN** the command fails with an error naming `report.crypt.cbor`, and `report.crypt.cbor` is unchanged

#### Scenario: A leftover offloaded payload file blocks encryption
- **WHEN** `flightbox encrypt <file> -o report` is run and only `report.crypt.json.payload` exists in the cryptainer storage, with or without `--bundle`
- **THEN** the command fails with an error naming `report.crypt.json.payload`, and no `report.crypt.json` is created

#### Scenario: A cryptainer in another format does not block encryption
- **WHEN** `flightbox encrypt <file> -o report` is run and the cryptainer storage holds a legacy `report.crypt` and `report.crypt.payload`, but no `report.crypt.json` nor `report.crypt.json.payload`
- **THEN** the command succeeds with a warning naming `report.crypt`, writes `report.crypt.json`, and leaves `report.crypt` and `report.crypt.payload` unchanged

#### Scenario: Generating a cryptoconf into an existing file is refused
- **WHEN** `flightbox cryptoconf generate-simple -o conf.json add-payload-cipher-layer ...` is run and `conf.json` already exists
- **THEN** the command fails with an error naming `conf.json`, and `conf.json` is unchanged

#### Scenario: Converting into an existing file is refused
- **WHEN** `flightbox convert-format conf.json` is run and `conf.cbor` already exists
- **THEN** the command fails with an error naming `conf.cbor` and mentioning `--force`, and `conf.cbor` is unchanged

#### Scenario: New output files are written as before
- **WHEN** one of these commands is run without `--force` and none of its target files exist
- **THEN** it succeeds and writes its output files, with the names and formats given by its options
