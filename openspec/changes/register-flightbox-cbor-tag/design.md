## Context

The label tag `0x57414353` was chosen in design P2 of `add-single-file-cryptainer-format` (archived on 2026-12-23),
which checked on 2026-12-10 that it was unassigned and planned to register it before generating the fixtures. On
2026-12-22 the maintainer set the request aside (task 8.1 of that change); the fixtures were generated with the tag,
which makes it final whatever the registry does. Generic tools such as `file` or CBOR diagnostic printers name a
tagged item after the registry, so an unregistered tag only costs that identification, not the reading of the files.

## Goals / Non-Goals

**Goals:** register the tag that flightbox files already carry, and record it in the format specification.

**Non-Goals:** changing the tag or the label (no other tag is requested, even if the experts suggest one: the files
exist); the media type `application/vnd.witnessangel.flightbox`, which follows the media type procedure and can be
requested apart.

## Decisions

- **The request is kept in this change (`request.md`)**, so that its text and the dates of the check and of the
  submission stay with the change when it is archived.
- **The range is first come, first served** (RFC 8949 section 9.2): the request needs a specification reference, which
  is `docs/specifications/flightbox_file_format.md` at a public URL; no standards document is needed.

## Risks / Trade-offs

- [Another format is assigned the tag before the request] → the files keep working, generic tools would name them
  after the other format, and task 1.1 stops so that the maintainer decides; the tag of the files cannot change.
- [The request waits indefinitely] → nothing breaks; this change stays active as the reminder.
