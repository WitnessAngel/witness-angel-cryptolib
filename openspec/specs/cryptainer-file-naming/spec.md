## Purpose

Defines how cryptainer files and their offloaded payload files are named for each document format, the letter case of the suffixes, how legacy `.crypt` cryptainers stay supported, and how cryptainer storages choose the format of the cryptainers they write.

## Requirements

### Requirement: Cryptainer filenames by format
When a cryptainer storage or the CLI chooses the name of a new cryptainer, it SHALL be `<basename>.crypt.json` for an Extended JSON cryptainer, `<basename>.crypt.cbor` for a WA-CBOR cryptainer and `<basename>.flightbox` for a flightbox file, never the legacy `<basename>.crypt`.

#### Scenario: Explicit legacy path
- **WHEN** a cryptainer is dumped to the filesystem at an explicit path `x.crypt`, outside any storage
- **THEN** it is written to `x.crypt` in Extended JSON, and loads back with the filesystem cryptainer loader

#### Scenario: Default storage writes JSON cryptainers
- **WHEN** a file `video.mp4` is encrypted into a cryptainer storage created without a format setting
- **THEN** the cryptainer is written as `video.mp4.crypt.json`, in Extended JSON

#### Scenario: CBOR storage writes CBOR cryptainers
- **WHEN** a file `video.mp4` is encrypted into a cryptainer storage set to the CBOR format
- **THEN** the cryptainer is written as `video.mp4.crypt.cbor`, in WA-CBOR

#### Scenario: Caller's basename kept as is
- **WHEN** a file `Video.MP4` is encrypted into a default cryptainer storage
- **THEN** the cryptainer is written as `Video.MP4.crypt.json`: the suffix is lowercase, and the basename keeps its letter case

#### Scenario: Flightbox storage writes flightbox files
- **WHEN** a file `video.mp4` is encrypted into a cryptainer storage set to the flightbox format
- **THEN** the cryptainer is written as `video.mp4.flightbox`, as a flightbox file

### Requirement: Letter case of cryptainer suffixes
The cryptainer suffixes (`.crypt`, `.crypt.json`, `.crypt.cbor`, `.flightbox`), the offloaded payload suffix `.payload` and the temporary suffix `~` SHALL be written in lowercase. When listing cryptainers, inferring their format or stripping their suffix, the suffixes `.crypt`, `.crypt.json`, `.crypt.cbor` and `.flightbox` SHALL be matched in any letter case, on every platform.

#### Scenario: Suffix in another letter case
- **WHEN** a storage directory holds `a.CRYPT.JSON` and `b.crypt.json`
- **THEN** listing returns both, on every platform, and `a.CRYPT.JSON` is read as Extended JSON, with its offloaded payload, if any, read from `a.CRYPT.JSON.payload`

#### Scenario: Flightbox suffix in another letter case
- **WHEN** a storage directory holds `c.FLIGHTBOX`
- **THEN** listing returns it, on every platform, and it is read as a flightbox file

### Requirement: Legacy cryptainers stay supported
The system SHALL keep listing, loading, validating, analysing, decrypting, deleting, purging and measuring legacy `<basename>.crypt` cryptainers, which are always Extended JSON, exactly as `.crypt.json` cryptainers. Cryptainer files SHALL be read in the format given by their suffix.

#### Scenario: Legacy cryptainer decrypted from storage
- **WHEN** a storage directory holds `old.crypt` and `old.crypt.payload` produced by a previous library version
- **THEN** `old.crypt` is listed, and decrypting it from the storage returns the original payload

#### Scenario: Legacy cryptainer purged
- **WHEN** a storage purge by age selects a legacy `old.crypt` cryptainer
- **THEN** both `old.crypt` and `old.crypt.payload` are deleted

### Requirement: Offloaded payload filename
The offloaded payload of a cryptainer SHALL be stored next to it, in a file named after the whole cryptainer filename followed by `.payload` (`x.crypt.payload`, `x.crypt.json.payload`, `x.crypt.cbor.payload`). For a temporary cryptainer, the payload filename SHALL be derived from the cryptainer filename without its temporary suffix. A flightbox file SHALL have no payload file: a file named after it with `.payload` SHALL NOT be read, written, counted in its size, nor deleted with it.

#### Scenario: CBOR cryptainer with offloaded payload
- **WHEN** a cryptainer is written as `x.crypt.cbor` with an offloaded payload
- **THEN** its payload ciphertext is written to `x.crypt.cbor.payload`, and loading `x.crypt.cbor` reads it from there

#### Scenario: Temporary cryptainer payload
- **WHEN** an encryption stream writes the temporary cryptainer `x.crypt.json~`
- **THEN** its payload is written to `x.crypt.json.payload`, the name it keeps once the cryptainer is finalized

#### Scenario: Stray payload file next to a flightbox file
- **WHEN** a storage directory holds `x.flightbox` and an unrelated `x.flightbox.payload`, and `x.flightbox` is deleted from the storage
- **THEN** `x.flightbox.payload` is left untouched, and it was not counted in the size of the cryptainer

### Requirement: Temporary cryptainer filenames
A cryptainer being written by an encryption stream SHALL be named after its final filename followed by the temporary suffix `~` (`x.crypt.json~`, `x.crypt.cbor~`, `x.flightbox~`), and SHALL be replaced by a cryptainer with its final filename when finalized. A temporary cryptainer SHALL be written and read in the format of its final filename. Listings of unfinished cryptainers SHALL include temporary cryptainers of the four suffixes, including legacy `x.crypt~` files.

#### Scenario: Unfinished CBOR cryptainer listed
- **WHEN** a CBOR encryption stream has started but not been finalized
- **THEN** listing unfinished cryptainers returns `x.crypt.cbor~`, listing finished cryptainers does not return it, and `x.crypt.cbor~` holds WA-CBOR

#### Scenario: Unfinished flightbox file listed
- **WHEN** a flightbox encryption stream has started but not been finalized
- **THEN** listing unfinished cryptainers returns `x.flightbox~`, and listing finished cryptainers does not return it

### Requirement: Listing covers every cryptainer suffix
Listing the finished cryptainers of a storage SHALL return every file whose name ends with `.crypt`, `.crypt.json`, `.crypt.cbor` or `.flightbox` (compared per the letter case requirement), each as a separate entry with its full filename, and SHALL NOT return payload files nor any other file. Cryptainers sharing a basename in several formats SHALL be listed as distinct cryptainers.

#### Scenario: Mixed storage
- **WHEN** a storage directory holds `a.crypt`, `a.crypt.payload`, `b.crypt.json`, `c.crypt.cbor`, `c.crypt.cbor.payload` and `notes.txt`
- **THEN** listing returns exactly `a.crypt`, `b.crypt.json` and `c.crypt.cbor`

#### Scenario: Same basename in two formats
- **WHEN** a storage directory holds both `a.crypt.json` and `a.crypt.cbor`
- **THEN** listing returns both, and each one can be decrypted or deleted without affecting the other or its payload

#### Scenario: Storage with a flightbox file
- **WHEN** a storage directory holds `c.crypt.cbor`, `c.crypt.cbor.payload`, `c.flightbox` and `c.flightbox.payload`
- **THEN** listing returns exactly `c.crypt.cbor` and `c.flightbox`

### Requirement: Storage format setting
A cryptainer storage SHALL have a format setting, Extended JSON, WA-CBOR or flightbox file, Extended JSON by default, which decides the format and suffix of the cryptainers it writes. The setting SHALL NOT restrict which cryptainers the storage lists or reads.

#### Scenario: CBOR storage reads JSON cryptainers
- **WHEN** a storage set to the CBOR format holds a `b.crypt.json` cryptainer
- **THEN** `b.crypt.json` is listed and can be decrypted

#### Scenario: JSON storage reads flightbox files
- **WHEN** a storage created without a format setting holds a `c.flightbox` file
- **THEN** `c.flightbox` is listed and can be decrypted

### Requirement: Warning on same basename in another format
When a cryptainer is about to be written as `<basename>` followed by the suffix of its format while a cryptainer with the same basename exists in another format (`<basename>.crypt`, or another of `.crypt.json`, `.crypt.cbor` and `.flightbox`), the system SHALL log a warning naming the existing file, and SHALL proceed without modifying the existing cryptainer or its payload.

#### Scenario: Encrypting next to a legacy cryptainer
- **WHEN** `video.mp4` is encrypted into a storage that already holds `video.mp4.crypt`
- **THEN** a warning naming `video.mp4.crypt` is logged, `video.mp4.crypt.json` is written, and `video.mp4.crypt` and its payload are left untouched

#### Scenario: Encrypting a flightbox file next to a CBOR cryptainer
- **WHEN** `video.mp4` is encrypted into a storage set to the flightbox format, which already holds `video.mp4.crypt.cbor` and `video.mp4.crypt.cbor.payload`
- **THEN** a warning naming `video.mp4.crypt.cbor` is logged, `video.mp4.flightbox` is written, and both existing files are left untouched

### Requirement: Flightbox file renamed at finalization
A flightbox file being written by an encryption stream SHALL be renamed from its temporary name to its final name at
finalization, once complete. An existing file of the final name SHALL only be replaced when overwriting was requested
(see the `cryptainer-overwrite-protection` capability), and then only by this rename; it SHALL be left untouched when
the stream fails before it, and in every case when overwriting was not requested.

#### Scenario: Recording in progress
- **WHEN** an encryption stream to `x.flightbox` has started but not been finalized
- **THEN** the directory holds `x.flightbox~` and no `x.flightbox`, and only the listing of unfinished cryptainers returns it

#### Scenario: Recording finalized
- **WHEN** this encryption stream is finalized
- **THEN** the directory holds `x.flightbox` and no `x.flightbox~`, and no `.payload` file was created

#### Scenario: Existing file kept until finalization
- **WHEN** an encryption stream to `x.flightbox` is started, requesting overwriting, while a finished `x.flightbox`
  exists, then fails before finalization
- **THEN** the existing `x.flightbox` still holds its former bytes

#### Scenario: Existing file refused without overwriting
- **WHEN** an encryption stream to `x.flightbox` is created, without requesting overwriting, while a finished
  `x.flightbox` exists
- **THEN** the creation fails with a `FileExistsError` naming `x.flightbox`, no `x.flightbox~` is created, and the
  existing `x.flightbox` still holds its former bytes

### Requirement: Flightbox storage writes single files
A cryptainer storage set to the flightbox format SHALL write every cryptainer as one flightbox file, whatever its setting for inline or offloaded payloads. It SHALL stream the payload into the file when the cryptoconf allows streaming, and write the file in one call otherwise.

#### Scenario: Offloading disabled
- **WHEN** a file `video.mp4` is encrypted into a storage set to the flightbox format and to inline payloads
- **THEN** the storage receives `video.mp4.flightbox`, holding the ciphertext as chunks, and no payload file

#### Scenario: Recording stream
- **WHEN** an encryption stream is created on a storage set to the flightbox format, fed with chunks, and finalized
- **THEN** the storage holds one finished flightbox file, which decrypts to the chunks given

### Requirement: Cryptainers written to an explicit path
Library functions that write a cryptainer to an explicit path given by the caller SHALL write it to that path, in the format implied by its name once a temporary `~` suffix is removed: a flightbox file for a name ending with `.flightbox`, WA-CBOR for a name ending with `.cbor` (both compared per the letter case requirement), Extended JSON otherwise (legacy `.crypt` paths, `.json` paths, and paths without any of these suffixes, as accepted today).

#### Scenario: Explicit flightbox path
- **WHEN** a cryptainer is dumped to the filesystem at an explicit path `x.flightbox`, outside any storage
- **THEN** it is written to `x.flightbox` as a flightbox file, no payload file is written, and it loads back with the filesystem cryptainer loader

### Requirement: Actual file names of cryptainers
Listings of cryptainers SHALL return the actual file names, and payload files SHALL be opened at the exact cryptainer filename followed by `.payload`, the filesystem resolving letter case.

#### Scenario: Listed name and payload file of a mixed-case cryptainer
- **WHEN** a storage directory holds `d.Crypt.Cbor` and its offloaded payload file `d.Crypt.Cbor.payload`
- **THEN** listing returns `d.Crypt.Cbor`, and the payload is read from `d.Crypt.Cbor.payload`

### Requirement: Cryptainer basenames naming a data stream on Windows
On Windows, `is_file_basename()` SHALL return `False` for a name holding `:`, so that `flightbox encrypt` refuses such an output basename, given with `-o` or taken from the input file name, as a usage error before creating any file. On other systems, `:` SHALL stay an ordinary character of basenames.

#### Scenario: Colon in the output basename
- **WHEN** `flightbox encrypt` is run on Windows with `-o ab:c`
- **THEN** it fails with a usage error naming the output basename, and no file is created in the storage directory

#### Scenario: Colon on POSIX systems
- **WHEN** `is_file_basename("rec_20:43")` is called on Linux
- **THEN** it returns `True`

### Requirement: NUL in cryptainer basenames
`is_file_basename()` SHALL return `False` for a name holding the NUL character, on every system, so that `flightbox encrypt` refuses such an output basename as a usage error before creating any file.

#### Scenario: NUL in the output basename
- **WHEN** `flightbox encrypt data.bin -o "a<NUL>b"` is run, `<NUL>` being the character U+0000
- **THEN** it fails with a usage error naming the output basename, without a traceback, and no file is created in the storage directory

#### Scenario: NUL in a basename check
- **WHEN** `is_file_basename("a\x00b")` is called
- **THEN** it returns `False`
