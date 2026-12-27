# cryptainer-overwrite-protection Specification

## Purpose

Keeps the library from overwriting existing cryptainer files and their offloaded payloads: existing targets are refused by default before any encryption work, targets appearing during a write are not overwritten, and overwriting happens only on request.

## Requirements

### Requirement: Targets of a cryptainer write
The targets of a write of cryptainer files SHALL be every file it would create or replace: the cryptainer file, its
offloaded payload file when the payload is offloaded, and its temporary file (the cryptainer filename followed by `~`)
when the cryptainer is streamed or is a flightbox file.

#### Scenario: Targets of a streamed WA-CBOR cryptainer
- **WHEN** an encryption stream to `x.crypt.cbor` is created
- **THEN** its targets are `x.crypt.cbor`, `x.crypt.cbor.payload` and `x.crypt.cbor~`

### Requirement: Existing cryptainer files are not overwritten by default
A library function that writes cryptainer files SHALL, unless overwriting was requested, refuse a target that already
exists, raising a `FileExistsError` whose `filename` is the path of that target. A refused write SHALL leave every
existing file unchanged and no file of its own behind, for every cryptainer file format, written in one call or
streamed, directly or through a cryptainer storage.

#### Scenario: Dumping over an existing Extended JSON cryptainer
- **WHEN** a cryptainer is dumped with an offloaded payload to `x.crypt.json` while `x.crypt.json` and
  `x.crypt.json.payload` exist, without requesting overwriting
- **THEN** a `FileExistsError` naming `x.crypt.json` is raised, and both existing files keep their former bytes

#### Scenario: A leftover payload file blocks a dump
- **WHEN** a cryptainer is dumped with an offloaded payload to `x.crypt.cbor` while only `x.crypt.cbor.payload`
  exists, without requesting overwriting
- **THEN** a `FileExistsError` naming `x.crypt.cbor.payload` is raised, the payload file is unchanged, and no
  `x.crypt.cbor` is created

#### Scenario: Writing over an existing flightbox file
- **WHEN** a finished cryptainer is written in one call to `x.flightbox` while `x.flightbox` exists, without
  requesting overwriting
- **THEN** a `FileExistsError` naming `x.flightbox` is raised, `x.flightbox` keeps its former bytes, and no
  `x.flightbox~` remains

#### Scenario: Storage encryption to an existing name
- **WHEN** a cryptainer storage encrypts a file of basename `video.mp4` while it holds `video.mp4.crypt.json`,
  without requesting overwriting
- **THEN** a `FileExistsError` naming `video.mp4.crypt.json` is raised, and the existing cryptainer and its payload
  are unchanged

#### Scenario: A leftover temporary cryptainer blocks a stream
- **WHEN** an encryption stream to `x.crypt.json` is created while only `x.crypt.json~` exists, without requesting
  overwriting
- **THEN** a `FileExistsError` naming `x.crypt.json~` is raised, and `x.crypt.json~` is unchanged

### Requirement: Existing targets are refused before any encryption work
An existing target SHALL be refused before any key is generated, any random value is drawn, any trustee is called,
and any byte of the payload is read or written.

#### Scenario: Stream to an existing cryptainer
- **WHEN** an encryption stream to `x.crypt.json` is created while `x.crypt.json` exists, with a cryptoconf using a
  remote trustee, without requesting overwriting
- **THEN** a `FileExistsError` is raised by the creation of the stream, and the trustee is never called

### Requirement: Targets appearing during a write are not overwritten
A target file which did not exist when a write started, but which appears before the write creates it (e.g. created by
another process), SHALL be refused like an existing one, unless overwriting was requested: the write SHALL fail with a
`FileExistsError` naming it, and SHALL leave that file unchanged.

#### Scenario: Cryptainer file created during a recording
- **WHEN** an encryption stream to `x.crypt.json` is started, another process then creates `x.crypt.json`, and the
  stream is finalized, without requesting overwriting
- **THEN** the finalization fails with a `FileExistsError` naming `x.crypt.json`, and the file created by the other
  process is unchanged

#### Scenario: Two writers of the same flightbox file
- **WHEN** two encryption streams to `x.flightbox` are created one after the other, without requesting overwriting
- **THEN** the creation of the second one fails with a `FileExistsError` naming `x.flightbox~`, and the first one can
  still be finalized into `x.flightbox`

### Requirement: Overwriting on request
Each library function that writes cryptainer files SHALL accept a request to overwrite its targets, off by default.
With it, existing targets SHALL be replaced: a flightbox file only by renaming its complete temporary file over it, and
an Extended JSON or WA-CBOR cryptainer and its payload by rewriting them, a replacement which is not atomic, as
documented by these functions.

#### Scenario: Overwriting a cryptainer on request
- **WHEN** a cryptainer is dumped with an offloaded payload to `x.crypt.json`, requesting overwriting, while
  `x.crypt.json` and `x.crypt.json.payload` exist
- **THEN** both files are replaced, and `x.crypt.json` loads back as the new cryptainer with its new payload

#### Scenario: Overwriting a flightbox file on request
- **WHEN** an encryption stream to `x.flightbox` is created requesting overwriting while `x.flightbox` exists, and
  fails before finalization
- **THEN** `x.flightbox` keeps its former bytes
