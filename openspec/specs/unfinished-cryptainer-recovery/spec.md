# unfinished-cryptainer-recovery Specification

## Purpose

Keeps the savegame and partial payload of a failed recording for recovery, and makes sure that a stale temporary cryptainer left by a crash at finalization never owns, deletes or purges the payload of its finished cryptainer: the finalization order, the purge of stale temporary cryptainers, and the commits of running recordings to the storage device.

## Requirements

### Requirement: Failed recordings are kept for recovery
When an encryption stream which wrote its temporary cryptainer (the savegame) fails, or is aborted, before
finalization, the library SHALL keep that temporary cryptainer and the ciphertext written until then (its payload
file, or the chunks of its temporary flightbox file), so that they can be decrypted as an unfinished cryptainer. When
it fails before its temporary cryptainer was written, or was created without one, it SHALL delete the payload file it
created.

#### Scenario: Input broken during a recording
- **WHEN** an encryption stream to `x.crypt.json`, created with its initial cryptainer, receives chunks, then fails on
  a chunk
- **THEN** `x.crypt.json~` and `x.crypt.json.payload` remain, no `x.crypt.json` is written, and `x.crypt.json~`
  decrypts with `allow_unfinished` to a prefix of the chunks it received

#### Scenario: Recording without savegame
- **WHEN** an encryption stream to `x.crypt.cbor` created without its initial cryptainer fails on a chunk
- **THEN** no `x.crypt.cbor.payload` nor `x.crypt.cbor~` remains

### Requirement: A stale temporary cryptainer does not own the payload of its finished cryptainer
When a temporary document cryptainer (`x.crypt.json~`, `x.crypt.cbor~`, legacy `x.crypt~`) exists next to the
finished cryptainer of the same final name, deleting the temporary cryptainer SHALL delete only the temporary file,
and SHALL leave the shared payload file and the finished cryptainer untouched. The size of such a temporary cryptainer
SHALL exclude that payload file.

#### Scenario: Crash between the final dump and the deletion of the savegame
- **WHEN** a storage holds `x.crypt.json`, `x.crypt.json~` and `x.crypt.json.payload`, and `x.crypt.json~` is deleted
- **THEN** `x.crypt.json` and `x.crypt.json.payload` remain, and `x.crypt.json` still decrypts

#### Scenario: Size of a stale temporary cryptainer
- **WHEN** a storage holds `x.crypt.json`, `x.crypt.json~` and `x.crypt.json.payload`, and the size of each listed
  cryptainer is computed
- **THEN** the payload file is counted in the size of `x.crypt.json` only

#### Scenario: Temporary cryptainer alone
- **WHEN** a storage holds `x.crypt.json~` and `x.crypt.json.payload` but no `x.crypt.json`, and `x.crypt.json~` is
  deleted
- **THEN** both files are deleted

### Requirement: Stale temporary cryptainers are purged first
A storage purge SHALL delete every temporary cryptainer whose finished cryptainer exists, whatever the age, quota and
count settings of the storage and before applying them, unless an encryption in progress in this storage instance is
writing it. It SHALL apply its settings to the other cryptainers, finished or not, as before, without counting the
deleted stale files.

#### Scenario: Purge with a stale savegame
- **WHEN** a storage limited to 10 cryptainers holds 3 finished cryptainers, one of them next to its stale temporary
  cryptainer, and it is purged
- **THEN** only the stale temporary file is deleted, and the 3 finished cryptainers and their payloads remain

### Requirement: Recordings are committed to the storage device while they run
While an encryption stream writes a recording, each output of the cipher SHALL be handed to the operating system when
it is produced, and the file receiving the ciphertext SHALL be committed to the storage device at a configurable
interval, a few seconds by default, and at finalization. Committing can be disabled for one stream.

#### Scenario: Ciphertext visible to other processes
- **WHEN** an encryption stream to `x.crypt.json` has encrypted chunks, and another process reads
  `x.crypt.json.payload`
- **THEN** it reads all the ciphertext the stream's cipher has produced so far

#### Scenario: Periodic commit
- **WHEN** an encryption stream with a commit interval of 1 second receives chunks for 3 seconds
- **THEN** its ciphertext file was committed to the storage device at least twice before finalization

### Requirement: Finalization order
At the finalization of a stream writing a document cryptainer, the library SHALL commit the payload file to the storage
device before writing the finished cryptainer, and SHALL commit the finished cryptainer before deleting the temporary
cryptainer, so that after a crash at any point either the temporary or the finished cryptainer describes a payload
which is on the device.

#### Scenario: Crash after the final dump
- **WHEN** the process stops right after the finished `x.crypt.json` was written and committed, before
  `x.crypt.json~` was deleted
- **THEN** `x.crypt.json` decrypts without error, and `x.crypt.json~` is a stale temporary cryptainer as above
