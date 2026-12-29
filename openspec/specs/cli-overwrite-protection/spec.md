## Purpose

Defines how the `flightbox` CLI handles output files and directories that already exist, so that no user data is destroyed by default: existing files are only overwritten on explicit request, and existing directories never are.

## Requirements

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

### Requirement: The existence check happens before any costly or interactive step
A command SHALL detect a blocking existing file before it prompts for a passphrase, encrypts or decrypts any payload, or contacts a remote trustee or gateway.

#### Scenario: No decryption work is done when the output file exists
- **WHEN** `flightbox cryptainer decrypt` is run without `--force` and its output file already exists
- **THEN** the command fails without attempting to decrypt the cryptainer, and without contacting any trustee

#### Scenario: No encryption work is done when the cryptainer exists
- **WHEN** `flightbox encrypt` is run without `--force` and a target cryptainer file already exists
- **THEN** the command fails without reading or encrypting the input payload

### Requirement: The --force flag allows overwriting existing files silently
`encrypt`, `cryptainer decrypt`, `cryptoconf generate-simple` and `convert-format` SHALL accept a `--force` flag, in long form only, documented in their `--help`. With this flag, existing target files SHALL be overwritten without any prompt, error or warning about them, and the command SHALL otherwise behave as without the flag.

#### Scenario: Forced decryption overwrites the output file
- **WHEN** `flightbox cryptainer decrypt <name>.crypt -o out.bin --force` is run and `out.bin` already exists
- **THEN** the command succeeds and `out.bin` contains the decrypted payload

#### Scenario: Forced encryption overwrites the cryptainer
- **WHEN** `flightbox encrypt <file> -o report --force` is run and `report.crypt.json` and `report.crypt.json.payload` already exist in the cryptainer storage
- **THEN** the command succeeds, and the stored `report.crypt.json` cryptainer decrypts to the new input file

#### Scenario: Forced cryptoconf generation overwrites the output file
- **WHEN** `flightbox cryptoconf generate-simple --force -o conf.json add-payload-cipher-layer ...` is run and `conf.json` already exists
- **THEN** the command succeeds and `conf.json` contains the new cryptoconf

#### Scenario: Forced conversion overwrites the target files
- **WHEN** `flightbox convert-format x.crypt.json --force` is run on an offloaded cryptainer, and `x.crypt.cbor` and `x.crypt.cbor.payload` already exist
- **THEN** the command succeeds, and both target files are replaced by the conversion result and the copied payload

### Requirement: Standard output is not subject to overwrite protection
Writing to STDOUT SHALL NOT be blocked, whether by default or through `-`, and SHALL NOT require `--force`.

#### Scenario: Cryptoconf printed to STDOUT
- **WHEN** `flightbox cryptoconf generate-simple add-payload-cipher-layer ...` is run without `-o`
- **THEN** the cryptoconf is printed on STDOUT, as before

#### Scenario: Decryption to STDOUT
- **WHEN** `flightbox cryptainer decrypt <name>.crypt -o -` is run
- **THEN** the decrypted payload is written to STDOUT, and no file named `-` is checked or created

### Requirement: Existing directories are never overwritten
No `flightbox` command SHALL overwrite, merge into or delete an existing directory that the user designates as a target to be created, and no option SHALL exist to allow it. `authenticator create DIR` SHALL fail when anything already exists at `DIR`, file or directory, with a usage error naming the path, printed before the passphrase prompt. The user must remove the existing path manually. Likewise, a file output path that designates an existing directory SHALL be rejected, with or without `--force`.

#### Scenario: Creating an authenticator in an existing directory is refused
- **WHEN** `flightbox authenticator create DIR` is run and `DIR` is an existing directory, even an empty one
- **THEN** the command fails with an error stating that the target directory must not exist yet, without prompting for a passphrase
- **AND** the content of `DIR` is unchanged

#### Scenario: Creating an authenticator over an existing file is refused
- **WHEN** `flightbox authenticator create DIR` is run and `DIR` is an existing regular file
- **THEN** the command fails with a usage error naming `DIR`, without prompting for a passphrase and without a traceback, and the file is unchanged

#### Scenario: No force option for authenticator creation
- **WHEN** `flightbox authenticator create --help` is displayed
- **THEN** it offers no `--force` option, and passing `--force` fails as an unknown option

#### Scenario: Output file path pointing to a directory is refused even with --force
- **WHEN** `flightbox cryptainer decrypt <name>.crypt -o some_dir --force` is run and `some_dir` is an existing directory
- **THEN** the command fails with an error naming `some_dir`, and `some_dir` is unchanged

### Requirement: No ambiguous -f short option
No `flightbox` command SHALL accept `-f` as a short option. `--force` and `--format` SHALL only be available in their long forms, and their `--help` SHALL list no short alias for them.

#### Scenario: -f is rejected on a listing command
- **WHEN** `flightbox cryptainer list -f json` is run
- **THEN** the command fails with a "No such option" usage error, and `flightbox cryptainer list --format json` keeps working

#### Scenario: -f is rejected on a writing command
- **WHEN** `flightbox cryptainer decrypt <name>.crypt -o out.bin -f` is run and `out.bin` already exists
- **THEN** the command fails with a "No such option" usage error, and `out.bin` is unchanged

#### Scenario: Help texts list no -f alias
- **WHEN** the `--help` of any `flightbox` command or subcommand is displayed
- **THEN** no option is listed with a `-f` short form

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

### Requirement: Targets appearing while encrypt runs are not overwritten
Without `--force`, a target file of `encrypt` which does not exist when the command checks its targets, but which
appears before the command creates it (e.g. created by another run of `encrypt` with the same output name), SHALL NOT
be overwritten: the command SHALL fail with a non-zero status and an error on stderr naming that file and mentioning
`--force`, and SHALL leave that file unchanged.

#### Scenario: Two concurrent encryptions to the same name
- **WHEN** two `flightbox encrypt <file> -o report` commands run at the same time on the same cryptainer storage,
  without `--force`
- **THEN** at most one of them succeeds, the other fails with an error naming `report.crypt.json` or
  `report.crypt.json.payload` and mentioning `--force`, and the stored `report.crypt.json` decrypts to the input of
  the command that succeeded

### Requirement: Write failures of encrypt reported without a traceback
When `flightbox encrypt` fails to create, write, replace or rename one of its files (for example a read-only target replaced with `--force`), it SHALL exit with a non-zero status and an error message naming the file and the reason, without a traceback.

#### Scenario: Read-only flightbox file replaced with --force
- **WHEN** `flightbox encrypt data.bin -o x --format flightbox --force` is run on Windows while `x.flightbox` has the read-only attribute
- **THEN** the command fails with an error naming `x.flightbox`, without a traceback, `x.flightbox` keeps its former bytes, and no `x.flightbox~` is left

#### Scenario: Read-only cryptainer file replaced with --force
- **WHEN** `flightbox encrypt data.bin -o x --force` is run while `x.crypt.json` has the read-only attribute (Windows) or the mode `0444` (POSIX) and `x.crypt.json.payload` exists
- **THEN** the command fails with an error naming `x.crypt.json`, without a traceback, and `cryptainer decrypt x.crypt.json` still gives the previous content
