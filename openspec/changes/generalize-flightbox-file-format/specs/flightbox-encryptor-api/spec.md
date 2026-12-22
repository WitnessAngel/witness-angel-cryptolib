## ADDED Requirements

### Requirement: Flightbox file creation call
Next to the inline and offloaded creation calls, an encryptor SHALL be created for a flightbox file by a third call, `create_flightbox_file` in the casing of each language. It SHALL take the device profile, the optional metadata, the options, and the destination in languages whose encryptors push their output. No option or flag of the other calls SHALL select this layout.

#### Scenario: Creation call in each language
- **WHEN** a program creates a flightbox file encryptor
- **THEN** it calls:
  - `wa_cryptainer_encryptor_create_flightbox_file` (with a committing sink) in C;
  - `create_flightbox_file` (with a committing sink) in Rust;
  - `NewFlightboxFileEncryptor` (with a writer that has `Sync() error`) in Go;
  - `createFlightboxFile` in TypeScript;
  - `createFlightboxFile` (with a committing output) in Java;
  - `init(flightboxFile:)` (with a `FileHandle`, or a write closure and a commit closure) in Swift.

### Requirement: Committing destinations
In C, Rust, Go, Java and Swift, the destination of a flightbox file encryptor SHALL provide a write operation and a commit operation, the commit asking the storage device to hold every byte written so far. Go, Java and Swift SHALL provide a ready-made destination over their file type. The C and Rust libraries, which have no file API, leave it to their host tools.

#### Scenario: File destinations
- **WHEN** a program streams a payload into an open file through the ready-made destination of Go, Java or Swift
- **THEN** each commit flushes the file to its device: `File.Sync()` in Go, `FileChannel.force(true)` in Java, `FileHandle.synchronize()` in Swift

### Requirement: Commit points of the bindings that return bytes
In TypeScript, the creation call SHALL return the label and head bytes, and the finalizing call the bytes of the last chunk and the tail, as separate members. The binding documentation SHALL state that the caller writes and commits each of them before going on.

#### Scenario: TypeScript commit points
- **WHEN** a TypeScript program creates a flightbox file encryptor, gives it two chunks, and finalizes the cryptainer
- **THEN** the encryptor exposes the label and head bytes before the first chunk call, each chunk call returns the bytes of at most one chunk, and the finished cryptainer holds the remaining file bytes, ending with the tail

### Requirement: Flightbox file getter
Every encryptor SHALL tell whether it writes a flightbox file, through a member named `isFlightboxFile` in the casing of each language, available in every state. A flightbox file encryptor SHALL report the WA-CBOR document format, and `isOffloaded` as true, since its documents carry the offloaded marker.

#### Scenario: Getters of a flightbox file encryptor
- **WHEN** a program queries a flightbox file encryptor in each language
- **THEN** `isFlightboxFile` and `isOffloaded` are true, and `documentFormat` is WA-CBOR

### Requirement: Finished cryptainer of a flightbox file
The finished cryptainer of a flightbox file encryptor SHALL give its tail as its document, the WA-CBOR document format, and `.flightbox` as its cryptainer suffix.

#### Scenario: Document saved apart
- **WHEN** the document of the finished cryptainer of a flightbox file encryptor is written to a separate file
- **THEN** its bytes equal the tail of the flightbox file, and the cryptainer suffix of the finished cryptainer is `.flightbox`

#### Scenario: C cryptainer suffix
- **WHEN** a C program calls `wa_cryptainer_encryptor_get_cryptainer_suffix` on an encryptor, C having no finished cryptainer object
- **THEN** it returns `WA_FLIGHTBOX_FILE_SUFFIX` for a flightbox file encryptor, and `.crypt.json` or `.crypt.cbor`, by the document format, for the others, in every state

### Requirement: Flightbox suffix constants
Every covered implementation SHALL expose the flightbox file suffix `.flightbox` and the temporary suffix `~` as public constants.

#### Scenario: C constants
- **WHEN** a C program builds the names of a flightbox file and of its temporary file
- **THEN** it can use the public constants `WA_FLIGHTBOX_FILE_SUFFIX`, equal to `".flightbox"`, and `WA_TEMPORARY_FILE_SUFFIX`, equal to `"~"`

### Requirement: Flightbox basename helpers
`normalizeCryptainerBasename` SHALL also strip a trailing `.flightbox`, in any letter case. The bindings and the Go library SHALL provide `flightboxFileName`, which appends `.flightbox` to a normalized basename.

#### Scenario: Normalization and flightbox file name
- **WHEN** `normalizeCryptainerBasename("Clip.FlightBox")` is called, then `flightboxFileName` with the result
- **THEN** they return `Clip` and `Clip.flightbox`

### Requirement: Flightbox layout of the file helpers
`encryptToFiles` SHALL accept a flightbox layout. It SHALL then write `<basename>.flightbox` and no payload file, and return an `EncryptedFiles` result whose cryptainer file is the flightbox file and whose payload file is absent.

#### Scenario: Flightbox file written by the helper
- **WHEN** `encryptToFiles` is called with the basename `clip` and the flightbox layout
- **THEN** it writes `clip.flightbox`, no other file remains in the directory, and the result names `clip.flightbox` without a payload file

### Requirement: File helpers refuse to overwrite flightbox files
With the flightbox layout, `encryptToFiles` SHALL refuse, with the file-exists error of the language, a final file or a temporary file `<basename>.flightbox~` that already exists, or that appears before the rename. It SHALL leave such a file unchanged.

#### Scenario: Leftover recording
- **WHEN** `encryptToFiles` targets `clip.flightbox` while only `clip.flightbox~` exists
- **THEN** it fails with the file-exists error before encrypting anything, `clip.flightbox~` is unchanged, and no `clip.flightbox` is created

#### Scenario: File appearing during the recording
- **WHEN** `clip.flightbox` is created by another program while `encryptToFiles` writes `clip.flightbox~`
- **THEN** the helper fails with the file-exists error, the other program's file is unchanged, and `clip.flightbox~` is deleted

### Requirement: Flightbox entries in the cross-language API table
The cross-language API table of the encryptor specification SHALL name, in each covered implementation, the flightbox file creation call, its destination type, `isFlightboxFile`, the suffix constants, `flightboxFileName` and the flightbox layout of `encryptToFiles`.

#### Scenario: Table rows
- **WHEN** the cross-language API table of the encryptor specification is read
- **THEN** it has a row for each of these members, with a cell for every covered implementation
