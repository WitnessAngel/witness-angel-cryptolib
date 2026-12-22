# file-name-unicode-normalization Specification

## Purpose

Defines the Unicode normalization form of the file names that the library, its command-line interface, and the host tools and file helpers of the flightbox ports create. The goal is that the same name gives the same bytes on every platform. The spec also says which strings are left as given: paths of existing files, strings stored inside cryptainers, and names in undecodable encodings. In the examples below, `Café` (NFC) ends with the single code point U+00E9, and `Café` (NFD) ends with `e` followed by U+0301.

## Requirements

### Requirement: Created file names are in NFC
When the CPython library or its CLI creates a file whose name comes from a caller-supplied or derived string, it SHALL convert that string to Unicode Normalization Form C (NFC) before building the name. This covers cryptainer basenames given to a cryptainer storage, `encrypt --output-basename`, and the last path component of `--output-file` options. Suffixes added by the library are unaffected.

#### Scenario: NFD basename in a storage
- **WHEN** a payload is encrypted into a cryptainer storage with the basename `Café` (NFD) + `.mp4`
- **THEN** the cryptainer file is named `Café.mp4.crypt.json` with `Café` in NFC, and no file name in the storage contains U+0301

#### Scenario: NFD output basename on the CLI
- **WHEN** `encrypt` is run with `--output-basename` set to `Café` (NFD)
- **THEN** the cryptainer is written as `Café.crypt.json` with `Café` in NFC

#### Scenario: NFD output file of decrypt
- **WHEN** `cryptainer decrypt` is run with `--output-file` set to `out/Café.txt` (NFD in its last component)
- **THEN** the decrypted file is written in the existing directory `out` as `Café.txt` in NFC

### Requirement: Names derived from input file names are in NFC
When a name to create is derived from the name of an input file, the derived name SHALL be in NFC, while the input file SHALL be opened under its exact given path.

#### Scenario: Encrypting an NFD-named file without an output basename
- **WHEN** `encrypt` is run on an existing input file named `Café.txt` (NFD) without `--output-basename`
- **THEN** the input file is read under its NFD name, and the cryptainer is written as `Café.txt.crypt.json` in NFC

### Requirement: Paths of existing files are used as given
Paths that designate existing files or directories SHALL NOT be normalized. This covers input files, cryptoconf and metadata files, keystore and storage directories, cryptainers to read, and the directory part of output paths. Opening them SHALL use the exact code points given.

#### Scenario: NFD directory on a byte-comparing file system
- **WHEN** on Linux, a storage directory is named `Café` (NFD) and a cryptainer storage is opened on that path
- **THEN** the storage reads and writes in that directory, and does not create a directory named `Café` in NFC

### Requirement: Undecodable names are kept
A name that is not a valid Unicode string SHALL be used as given, without normalization and without an error caused by normalization. On POSIX systems this means bytes that are not valid UTF-8, such as those decoded with surrogate escapes in Python.

#### Scenario: Latin-1 basename on Linux
- **WHEN** on Linux, a cryptainer storage receives a basename containing the byte 0xE9 decoded as a surrogate escape
- **THEN** the cryptainer is created with that byte in its name, as before

### Requirement: Storage name comparisons use NFC forms
When a cryptainer storage compares names, it SHALL compare their NFC forms. This applies to detecting a cryptainer with the same basename in another format, and to resolving a cryptainer name that matches no listed file exactly. Such a name SHALL resolve to the single listed cryptainer whose name has the same NFC form. If several listed cryptainers match, the lookup SHALL fail with an error naming them.

#### Scenario: Existing NFD cryptainer looked up by its NFC name
- **WHEN** a storage directory holds `Café.crypt.json` (NFD), copied from another system, and it is decrypted from the storage under the name `Café.crypt.json` (NFC)
- **THEN** the NFD cryptainer is found and decrypted

#### Scenario: Ambiguous lookup
- **WHEN** on Linux, a storage directory holds both `Été.crypt.json` (NFD) and `Été.crypt.json` (NFC), and a lookup uses `Été.crypt.json` with its `É` precomposed and its `é` decomposed
- **THEN** the lookup fails with an error naming both files

#### Scenario: Same basename in another format, in another normalization form
- **WHEN** a storage holds `Café.crypt` (NFD) and a payload is encrypted with the basename `Café` (NFC)
- **THEN** a warning naming `Café.crypt` is logged, as for an identical basename

### Requirement: No renaming of existing names
Listing, reading, decrypting and deleting SHALL NOT create, rename or delete any file because of the normalization form of its name. Listings SHALL return actual file names, including NFD ones.

#### Scenario: Listing an NFD cryptainer
- **WHEN** a storage directory holds `Café.crypt.json` (NFD) and it is listed
- **THEN** the listing returns the NFD name, and the file keeps its name

### Requirement: Strings stored in cryptainers are not normalized
Normalization of names SHALL NOT change any string stored inside a cryptainer, a cryptoconf or a keystore. This covers cryptainer metadata, cryptoconf fields and other authenticated data, which SHALL be written with the exact code points given by the caller.

#### Scenario: NFD metadata value
- **WHEN** a cryptainer is created with metadata `{"place": "Café"}` (NFD) and then decrypted
- **THEN** the metadata read back is `Café` in NFD, unchanged

### Requirement: Passphrases are normalized with NFKC
Passphrases SHALL be stripped of leading and trailing whitespace, converted to Unicode Normalization Form KC (NFKC), and encoded in UTF-8 before use. Names SHALL NOT use NFKC.

#### Scenario: Passphrase typed in NFD
- **WHEN** a private key is protected with the passphrase `Café` (NFC), and then unlocked with `Café` (NFD)
- **THEN** the key is unlocked

#### Scenario: Compatibility characters kept in names
- **WHEN** a payload is encrypted into a storage with the basename `ﬁle²` (ligature `ﬁ`, superscript two)
- **THEN** the cryptainer is named `ﬁle².crypt.json`, keeping both characters

### Requirement: Sensor record names are in NFC
Sensors and record aggregators SHALL build the names of records, tar members and tarfiles in NFC, whatever the normalization form of the configured sensor names and extensions.

#### Scenario: Sensor configured with an NFD name
- **WHEN** a sensor named `Caméra` (NFD) records into a tarfile aggregator
- **THEN** the tar member names and the cryptainer name contain `Caméra` in NFC

### Requirement: Flightbox host tools create NFC names
The file encryption tools of the flightbox ports SHALL convert the output basename to NFC before naming the cryptainer and payload files. This covers C, Rust and its WASI build, Go, Java and Swift. A trailing cryptainer suffix SHALL be stripped after normalization. An undecodable basename SHALL be used as given. The tools of all ports SHALL produce identical file names for the same arguments.

#### Scenario: NFD output basename given to a host tool
- **WHEN** a flightbox file encryption tool is run with the output basename `Café.CRYPT` (NFD) and the WA-CBOR format
- **THEN** it writes `Café.crypt.cbor` with `Café` in NFC, and every port's tool writes the same name

### Requirement: Flightbox file helpers create NFC names
The binding helpers that create cryptainer and payload files from a basename SHALL convert the basename to NFC before naming the files. These are the TypeScript helper for Node.js-compatible runtimes, the Java helper and the Swift helper. The directory SHALL be used as given.

#### Scenario: Java helper called with an NFD basename
- **WHEN** the Java file helper encrypts a payload inline in Extended JSON with the basename `Café` (NFD)
- **THEN** it creates `Café.crypt.json` with `Café` in NFC in the given directory

### Requirement: Embedded core libraries use names as given
The C and Rust core libraries, which also target microcontrollers, SHALL NOT normalize names and SHALL NOT contain Unicode normalization tables. Their documentation SHALL state that names passed to them are used as given, and that host callers are to pass NFC names.

#### Scenario: Core library build size unchanged
- **WHEN** the C or Rust core library is built for a microcontroller target
- **THEN** it contains no Unicode normalization code or data
