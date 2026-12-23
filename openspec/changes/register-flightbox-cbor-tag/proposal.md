# Proposal

## Why

Every flightbox file starts with the CBOR sequence label of RFC 9277 around the tag 1463894867 (`0x57414353`, ASCII
`WACS`). That tag sits in the first come, first served range of the IANA "CBOR Tags" registry and is not registered:
the change `add-single-file-cryptainer-format` planned the request (its task 0.2, design P2), but on 2026-12-22 the
maintainer chose to wait, and the committed fixtures have since made the tag final. Until it is registered, another
format can be assigned the same tag, and a generic tool would then name flightbox files after it. This change holds
that request, apart from the format work, so that the format changes can be archived while it waits.

## What Changes

- Check again that the tag is unassigned in the registry (`tags.csv`).
- Write the registration request (tag, data item, semantics, point of contact, reference to
  `docs/specifications/flightbox_file_format.md`), for the maintainer to submit.
- Once IANA assigns the tag, record the registration in the format specification and in the CHANGELOG.
- The label bytes, the tag and the fixtures do not change: registering only records the tag that files already carry.
- Not in this change: the media type `application/vnd.witnessangel.flightbox` (design P2 of
  `add-single-file-cryptainer-format`), which may be requested later, separately.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

None. No requirement changes: the format and its label are specified by the capability `flightbox-file-format`, and the
registration is an administrative step outside the code (`skip_specs: true`).

## Impact

- External: a request to IANA (first come, first served, reviewed by the designated experts), sent by the maintainer.
- Documentation: `docs/specifications/flightbox_file_format.md` (the label section) and `CHANGELOG`, once the tag is
  assigned.
- No code, fixture or test change.
