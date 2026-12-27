## MODIFIED Requirements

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
