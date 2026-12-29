## Purpose

Defines how the `flightbox` CLI converts document files between Extended JSON and WA-CBOR, how its writing commands choose the format of their output, and how its reading commands accept both formats.

## Requirements

### Requirement: convert-format command
The CLI SHALL provide a `convert-format SOURCE` command, with an optional `-o/--output TARGET` path and a `--force` flag (long form only), that converts any Extended JSON or WA-CBOR document file (cryptoconf, cryptainer, cipherdict, keystore metadata...) without validating it against a cryptostructure schema, and that packs and unpacks flightbox files as their own requirements specify. The source file, and its payload file if any, SHALL never be modified, moved or deleted.

#### Scenario: Cryptoconf to CBOR
- **WHEN** `flightbox convert-format conf.json -o other.cbor` is run on a valid Extended JSON cryptoconf
- **THEN** `other.cbor` holds the WA-CBOR form of the same tree, and `conf.json` is unchanged

#### Scenario: Unknown target extension
- **WHEN** `flightbox convert-format conf.json -o conf.yaml` is run
- **THEN** the command fails with a usage error, and no file is written

#### Scenario: Target extension in another letter case
- **WHEN** `flightbox convert-format conf.json -o OTHER.CBOR` is run
- **THEN** `OTHER.cbor` holds the WA-CBOR form of the cryptoconf, on every platform

#### Scenario: Same-format normalization
- **WHEN** `flightbox convert-format old.crypt -o old.crypt.json` is run on a legacy cryptainer in CANONICAL Extended JSON
- **THEN** `old.crypt.json` holds the same tree in the library's default RELAXED Extended JSON

### Requirement: Derived target name
Without `-o`, the target path SHALL be derived from the source path: a final `.json` extension is replaced by `.cbor`, a final `.cbor` extension is replaced by `.json`, a final `.flightbox` extension is replaced by `.crypt.cbor`, extensions being matched in any letter case, and any other name gets the extension of the opposite format appended. The extension added by the command SHALL be lowercase, and the rest of the source name SHALL be kept as is.

#### Scenario: JSON cryptainer
- **WHEN** `flightbox convert-format video.mp4.crypt.json` is run
- **THEN** the target is `video.mp4.crypt.cbor`

#### Scenario: Legacy cryptainer
- **WHEN** `flightbox convert-format video.mp4.crypt` is run on a legacy Extended JSON cryptainer
- **THEN** the target is `video.mp4.crypt.cbor`

#### Scenario: Source extension in another letter case
- **WHEN** `flightbox convert-format Report.JSON` is run on an Extended JSON document
- **THEN** the source is read from `Report.JSON`, and the target is `Report.cbor`, on every platform

#### Scenario: Corpus-style name
- **WHEN** `flightbox convert-format 01_simple.cryptoconf` is run on an Extended JSON cryptoconf
- **THEN** the target is `01_simple.cryptoconf.cbor`

#### Scenario: Flightbox file
- **WHEN** `flightbox convert-format video.mp4.flightbox` is run on a finished flightbox file
- **THEN** the targets are `video.mp4.crypt.cbor` and `video.mp4.crypt.cbor.payload`

### Requirement: Offloaded payload is copied
When the converted document is a map whose `payload_ciphertext_struct` field equals the offloaded payload marker, and neither the source nor the target is a flightbox file, `convert-format` SHALL copy the source's payload file, named per the offloaded payload filename rule, to the payload filename of the target. If the source payload file is missing, the command SHALL fail without writing anything.

#### Scenario: Offloaded cryptainer converted
- **WHEN** `flightbox convert-format x.crypt.json` is run on a cryptainer whose payload is offloaded in `x.crypt.json.payload`
- **THEN** `x.crypt.cbor` and `x.crypt.cbor.payload` are written, the latter identical to `x.crypt.json.payload`, and both source files are unchanged

#### Scenario: Missing source payload
- **WHEN** the source cryptainer declares an offloaded payload but its payload file does not exist
- **THEN** the command fails with an error naming the missing payload file, and neither target file is written

### Requirement: convert-format overwrite protection
`convert-format` SHALL apply the `cli-overwrite-protection` rules to its target file and, when a payload is to be copied, to its target payload file. These checks SHALL run before the source document is converted and before any file is written. A file appearing at a target path after these checks SHALL NOT be overwritten without `--force`. Independently of `--force`, the command SHALL refuse a target path that, once normalized, resolves to the source file itself, or to the source payload file.

#### Scenario: Existing target refused
- **WHEN** `flightbox convert-format conf.json` is run while `conf.cbor` already exists
- **THEN** the command fails with an error naming `conf.cbor` and mentioning `--force`, and `conf.cbor` is unchanged

#### Scenario: Existing target payload refused
- **WHEN** an offloaded cryptainer `x.crypt.json` is converted while `x.crypt.cbor` is absent but `x.crypt.cbor.payload` exists
- **THEN** the command fails naming `x.crypt.cbor.payload`, and no file is written

#### Scenario: Forced overwrite
- **WHEN** `flightbox convert-format conf.json --force` is run while `conf.cbor` already exists
- **THEN** `conf.cbor` is replaced by the conversion result

#### Scenario: Target is the source
- **WHEN** `flightbox convert-format conf.json -o conf.json --force` is run
- **THEN** the command fails with a usage error, and `conf.json` is unchanged

#### Scenario: No -f short option
- **WHEN** `flightbox convert-format conf.json -f` is run
- **THEN** the command fails with a "No such option" usage error, and no file is written

### Requirement: Failed conversion leaves no output
When a conversion fails (unreadable or mislabeled source, malformed document, unsupported value, missing payload), `convert-format` SHALL exit with a non-zero status and an error message, and SHALL leave no new or partial target file, nor target payload file, behind.

#### Scenario: Unsupported value
- **WHEN** an Extended JSON document containing an unsupported value (such as a decimal NaN) is converted to WA-CBOR
- **THEN** the command fails naming the unsupported value, and no target file exists afterwards

### Requirement: Output format option of writing commands
The `encrypt` and `cryptoconf generate-simple` commands SHALL accept a `--format` option, in long form only like every option of the CLI, choosing the format of the file they write: `json|cbor|flightbox` for `encrypt`, `json|cbor` for `cryptoconf generate-simple`. For `encrypt`, the default SHALL be `json`, and the cryptainer SHALL be written with the suffix of its format.

#### Scenario: Encrypt to CBOR
- **WHEN** `flightbox encrypt video.mp4 --format cbor` is run
- **THEN** the storage receives `video.mp4.crypt.cbor` and, unless `--bundle` is given, `video.mp4.crypt.cbor.payload`

#### Scenario: Encrypt default
- **WHEN** `flightbox encrypt video.mp4` is run
- **THEN** the storage receives `video.mp4.crypt.json`

#### Scenario: Cryptoconf format from extension
- **WHEN** `flightbox cryptoconf generate-simple -o conf.cbor add-payload-cipher-layer ...` is run without `--format`
- **THEN** `conf.cbor` holds a WA-CBOR cryptoconf

#### Scenario: Contradicting format
- **WHEN** `flightbox cryptoconf generate-simple --format json -o conf.cbor ...` is run
- **THEN** the command fails with a usage error, and no file is written

#### Scenario: Cryptoconf extension in another letter case
- **WHEN** `flightbox cryptoconf generate-simple -o conf.CBOR add-payload-cipher-layer ...` is run without `--format`
- **THEN** `conf.cbor` holds a WA-CBOR cryptoconf, on every platform

#### Scenario: Cryptoconf as flightbox file refused
- **WHEN** `flightbox cryptoconf generate-simple --format flightbox add-payload-cipher-layer ...` is run
- **THEN** the command fails with a usage error, and no file is written

### Requirement: CLI reads both formats
Every CLI command reading a cryptoconf (`encrypt -c`, `cryptoconf validate`, `cryptoconf summarize`) SHALL accept Extended JSON and WA-CBOR files, including from STDIN, per the document file format recognition rules. Every cryptainer command SHALL accept cryptainers named with any of the `.crypt`, `.crypt.json`, `.crypt.cbor` and `.flightbox` suffixes. Suffixes SHALL be matched in any letter case, per the typed names requirement.

#### Scenario: CBOR cryptoconf validated
- **WHEN** `flightbox cryptoconf validate conf.cbor` is run on a valid WA-CBOR cryptoconf
- **THEN** the cryptoconf is reported valid

#### Scenario: Decrypt default output name
- **WHEN** `flightbox cryptainer decrypt video.mp4.crypt.cbor` is run without `-o`
- **THEN** the decrypted payload is written to `video.mp4`

#### Scenario: Premature suffix stripped
- **WHEN** `flightbox encrypt video.mp4 -o clip.crypt.json --format cbor` is run
- **THEN** the storage receives `clip.crypt.cbor`

#### Scenario: Premature suffix in another letter case
- **WHEN** `flightbox encrypt video.mp4 -o Clip.CRYPT` is run
- **THEN** the storage receives `Clip.crypt.json`, on every platform

### Requirement: Recognized extensions in typed names
The CLI SHALL match the extensions `.crypt`, `.json`, `.cbor` and `.flightbox`, and the suffixes `.crypt.json` and `.crypt.cbor`, in any letter case and on every platform, in the names given on its command line. Before deriving a name from a typed name, or creating a file at a typed path, it SHALL normalize such a trailing extension to lowercase, keeping the rest of the name as typed. It SHALL open existing files at their exact typed names.

#### Scenario: Created file gets a lowercase extension
- **WHEN** `flightbox convert-format conf.json -o Backup.CBOR` is run on a case-sensitive filesystem
- **THEN** `Backup.cbor` is written, and no `Backup.CBOR` file is created

#### Scenario: Decrypted output file gets a lowercase extension
- **WHEN** `flightbox cryptainer decrypt notes.json.crypt.json -o Out.JSON` is run on a case-sensitive filesystem
- **THEN** `Out.json` is written, and no `Out.JSON` file is created

#### Scenario: Cryptainer name derived from a typed input name
- **WHEN** `flightbox encrypt Notes.JSON` is run without `-o`
- **THEN** the cryptainer `Notes.json.crypt.json` is written, the input file being read at its exact name `Notes.JSON`

#### Scenario: Existing file opened as typed
- **WHEN** `flightbox cryptoconf validate CONF.JSON` is run on a case-sensitive filesystem holding only `CONF.JSON`
- **THEN** `CONF.JSON` is read, as Extended JSON

#### Scenario: Flightbox target in another letter case
- **WHEN** `flightbox convert-format x.crypt.cbor -o Y.FLIGHTBOX` is run on a case-sensitive filesystem
- **THEN** `Y.flightbox` is written, and no `Y.FLIGHTBOX` file is created

### Requirement: Flightbox file unpacked by convert-format
When its source is a flightbox file, `convert-format` SHALL write the cryptainer of the file, which is its last complete document, as a document file in the target format, with the offloaded payload marker, and the ciphertext of the file as the payload file of the target. A source which is unfinished, or whose loading reports any finding, SHALL be refused, and nothing SHALL be written.

#### Scenario: Unpacking to the two-file WA-CBOR layout
- **WHEN** `flightbox convert-format x.flightbox` is run on a finished flightbox file written by the library
- **THEN** `x.crypt.cbor` holds the bytes of the last document of the file, `x.crypt.cbor.payload` holds the content of its chunks, and `x.flightbox` is unchanged

#### Scenario: Unpacking a finished file under its temporary name
- **WHEN** `flightbox convert-format x.flightbox~` is run on a finished flightbox file left under its temporary name
- **THEN** the default targets are `x.crypt.cbor` and `x.crypt.cbor.payload`, the temporary suffix `~` being removed before the extension is replaced

#### Scenario: Unpacking to Extended JSON
- **WHEN** `flightbox convert-format x.flightbox -o x.crypt.json` is run
- **THEN** `x.crypt.json` and `x.crypt.json.payload` are written, and `x.crypt.json` decrypts to the same payload as the flightbox file

#### Scenario: Inconsistent source refused
- **WHEN** `flightbox convert-format x.flightbox` is run on a flightbox file whose documents fail the consistency check
- **THEN** the command fails with an error naming the failure, and no file is written

#### Scenario: Unfinished source refused
- **WHEN** `flightbox convert-format x.flightbox~` is run on an unfinished flightbox file
- **THEN** the command fails with an error stating that the cryptainer is unfinished, and no file is written

### Requirement: Cryptainer packed into a flightbox file
When its target extension is `.flightbox`, `convert-format` SHALL require a source which is a valid `FINISHED` cryptainer document, with its ciphertext inline or in its payload file. It SHALL write the same bytes as the library's one-call writer for this cryptainer, the same way, without holding the ciphertext in memory. Any other source, including a flightbox file, SHALL be refused, and nothing SHALL be written.

#### Scenario: Packing an offloaded cryptainer
- **WHEN** `flightbox convert-format x.crypt.cbor -o x.flightbox` is run on a cryptainer whose payload is offloaded in `x.crypt.cbor.payload`
- **THEN** `x.flightbox` is written, no `x.flightbox.payload` is written, both source files are unchanged, and the flightbox file decrypts to the same payload as the source

#### Scenario: Packing through a temporary file
- **WHEN** `flightbox convert-format x.crypt.cbor -o x.flightbox` is run, and `x.flightbox` appears while the file is written
- **THEN** the file is written as `x.flightbox~`, which is then renamed to `x.flightbox`, except that without `--force` this rename fails with an error naming `x.flightbox`, which is unchanged, and `x.flightbox~` is deleted

#### Scenario: Packing an inline JSON cryptainer
- **WHEN** `flightbox convert-format x.crypt.json -o x.flightbox` is run on a cryptainer with an inline ciphertext
- **THEN** `x.flightbox` holds the ciphertext as chunks, and its documents hold the offloaded payload marker

#### Scenario: Round trip
- **WHEN** a two-file WA-CBOR cryptainer written by the library is packed into a flightbox file, which is then unpacked to another name
- **THEN** the unpacked cryptainer file and payload file are identical to the original ones, byte for byte

#### Scenario: Source is not a finished cryptainer
- **WHEN** `flightbox convert-format conf.json -o conf.flightbox` is run on a cryptoconf, or `flightbox convert-format x.crypt.cbor~ -o x.flightbox` on a `STARTED` cryptainer
- **THEN** the command fails with an error stating that only finished cryptainers can be written as flightbox files, and no file is written

#### Scenario: Missing source payload
- **WHEN** `flightbox convert-format x.crypt.cbor -o x.flightbox` is run while `x.crypt.cbor.payload` does not exist
- **THEN** the command fails with an error naming the missing payload file, and no file is written

### Requirement: Encrypt to a flightbox file
The `encrypt` command SHALL accept `--format flightbox`. It SHALL then write the single file `<basename>.flightbox`, and no payload file, streaming the payload when the cryptoconf allows it. `--bundle` SHALL have no effect with this format, since its result is already a single file.

#### Scenario: Encrypt to a flightbox file
- **WHEN** `flightbox encrypt video.mp4 --format flightbox` is run
- **THEN** the storage receives `video.mp4.flightbox` and nothing else, and it decrypts to the content of `video.mp4`

#### Scenario: Bundle flag
- **WHEN** `flightbox encrypt video.mp4 --format flightbox --bundle` is run
- **THEN** the storage receives the same single file `video.mp4.flightbox`

### Requirement: Cryptainer commands report flightbox findings
`cryptainer decrypt` SHALL print, in its decryption report, the findings made when the flightbox file was loaded, an error finding counting as an error of the report. As for any report holding an error, the command SHALL fail without writing the payload, unless `--allow-errors` is given; it SHALL then write the payload decrypted with the last complete document. `cryptainer validate` SHALL fail, with an error naming the finding, for a flightbox file whose load gives an error finding.

#### Scenario: Decrypting an inconsistent file
- **WHEN** `flightbox cryptainer decrypt x.flightbox` is run on a flightbox file whose head and tail hold different metadata
- **THEN** the report printed holds an error entry naming `cryptainer_metadata`, and the command fails without writing the payload

#### Scenario: Decrypting an inconsistent file with --allow-errors
- **WHEN** `flightbox cryptainer decrypt x.flightbox --allow-errors` is run on the same file
- **THEN** the report printed holds the same error entry, and the payload decrypted with the last complete document is written

#### Scenario: Validating an inconsistent file
- **WHEN** `flightbox cryptainer validate x.flightbox` is run on the same file
- **THEN** the command fails with an error stating that the file is invalid and naming `cryptainer_metadata`

#### Scenario: Validating a consistent file
- **WHEN** `flightbox cryptainer validate x.flightbox` is run on a flightbox file written by the library
- **THEN** the cryptainer file is reported valid

### Requirement: Summary without the ciphertext
`cryptainer list` and `cryptainer summarize` SHALL NOT read the content of the chunks of a flightbox file. They SHALL show the cryptainer of its last complete document.

#### Scenario: Summarizing a big recording
- **WHEN** `flightbox cryptainer summarize x.flightbox` is run on a flightbox file of 1 GiB
- **THEN** the summary of its last document is printed, and the content of its chunks is not read

### Requirement: Source and target formats of convert-format
The source format of `convert-format` SHALL be recognized as specified by the document file format recognition rules, and by the recognition rules of flightbox files. The target format SHALL be the one given by the extension of `TARGET`, which SHALL be `.json`, `.cbor` or `.flightbox` in any letter case, normalized per the typed names requirement (any other extension is a usage error), or, without `-o`, the format opposite to the source's, WA-CBOR being the opposite of a flightbox file.

#### Scenario: Cryptainer to flightbox file
- **WHEN** `flightbox convert-format x.crypt.cbor -o x.flightbox` is run on a valid finished cryptainer
- **THEN** `x.flightbox` is a flightbox file holding this cryptainer, and `x.crypt.cbor` is unchanged

### Requirement: Writing of the convert-format target
The target of `convert-format` SHALL be written at the path given, once normalized, by the library's default writer of its format.

#### Scenario: WA-CBOR target written by the default writer
- **WHEN** `flightbox convert-format conf.json -o Out.CBOR` is run on a valid Extended JSON cryptoconf
- **THEN** `Out.cbor` holds the bytes that the library's default WA-CBOR writer gives for this cryptoconf

### Requirement: Payload file of a packed or unpacked document
Flightbox files have no payload file; when `convert-format` packs or unpacks a flightbox file, packing SHALL read, and unpacking SHALL write, the payload file of the document.

#### Scenario: No payload file for a flightbox target
- **WHEN** an offloaded cryptainer `x.crypt.json` is packed into `x.flightbox`
- **THEN** no `x.flightbox.payload` file is written

### Requirement: File format of a generated cryptoconf
For `cryptoconf generate-simple`, the format SHALL default to the one given by the `-o` file extension (`.json` or `.cbor`), and to `json` otherwise, the extension being matched in any letter case and normalized to lowercase in the created file name; a `--format` contradicting the `-o` extension SHALL be a usage error; CBOR output to STDOUT SHALL be written as raw bytes.

#### Scenario: CBOR cryptoconf written to STDOUT
- **WHEN** `flightbox cryptoconf generate-simple --format cbor add-payload-cipher-layer ...` is run without `-o`
- **THEN** the WA-CBOR bytes of the cryptoconf are written to STDOUT as raw bytes

### Requirement: Display format option of listing and viewing commands
On listing and viewing commands, `--format plain|json` SHALL keep its meaning of display format, and the `--help` of each command SHALL make clear whether its `--format` is a display format or a file format.

#### Scenario: Display format of a listing
- **WHEN** `flightbox cryptainer list --format json` is run
- **THEN** the cryptainers are listed in JSON, and the `--help` of `cryptainer list` presents its `--format` as a display format, while that of `encrypt` presents its `--format` as a file format

### Requirement: Cryptainer suffix stripped from the encrypt basename
When `encrypt -o` is given a basename ending with one of the `.crypt`, `.crypt.json`, `.crypt.cbor` and `.flightbox` suffixes, matched in any letter case, the suffix SHALL be stripped, and the lowercase suffix of the requested format appended.

#### Scenario: Premature flightbox suffix stripped
- **WHEN** `flightbox encrypt video.mp4 -o Clip.FLIGHTBOX --format cbor` is run
- **THEN** the storage receives `Clip.crypt.cbor`, on every platform

### Requirement: Default output name of cryptainer decrypt
When `cryptainer decrypt` derives its default output filename, it SHALL strip whichever of the `.crypt`, `.crypt.json`, `.crypt.cbor` and `.flightbox` suffixes the cryptainer name ends with, matched in any letter case; a temporary `~` name ends with none of them, and keeps getting the `.decrypted` extension.

#### Scenario: Flightbox file decrypted
- **WHEN** `flightbox cryptainer decrypt video.mp4.flightbox` is run without `-o`
- **THEN** the decrypted payload is written to `video.mp4`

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
