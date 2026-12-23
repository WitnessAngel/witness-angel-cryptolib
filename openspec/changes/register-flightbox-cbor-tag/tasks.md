## 1. Registration request

- [ ] 1.1 Check again that the tag 1463894867 (`0x57414353`) is unassigned in the IANA "CBOR Tags" registry (`tags.csv`), noting the date of the check in `request.md`. If it has been assigned meanwhile, stop and tell the maintainer, since the committed fixtures hold that tag. Verify that the date and the result of the check are in `request.md`.
  - _Moved from task 0.2 of `add-single-file-cryptainer-format` (archived on 2026-12-23), where the maintainer set it aside on 2026-12-22, choosing to wait._
- [ ] 1.2 Write the registration request in `request.md`: the tag, the data item (a byte string, `BOR`, in the RFC 9277 label), the semantics (Witness Angel flightbox file, a CBOR sequence of cryptainer documents and chunks), the point of contact, and the reference to `docs/specifications/flightbox_file_format.md` at a public URL. Verify that every field asked by the registry's template is filled.
- [ ] 1.3 Have the maintainer submit the request, or choose to wait again. Verify that `request.md` records the submission date, or the decision to wait.

## 2. Recording the assignment

- [ ] 2.1 Once IANA assigns the tag, state the registration (registry, tag, date) in the label section of `docs/specifications/flightbox_file_format.md`, and add a CHANGELOG line. Verify that the label bytes, the fixtures and the test vectors are unchanged (`git diff --stat` on `compatibility/` and the vectors shows nothing).
