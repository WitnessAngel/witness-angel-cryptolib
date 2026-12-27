## 1. Tests first

- [ ] 1.1 In `ports/bindings/typescript/tests/node/files.test.ts` (TS-PAR-1, requirement "Node.js helper file names"), add a test that encrypts with each basename `clip.crypt.json.crypt`, `clip.crypt.crypt`, `clip.flightbox.crypt` and `.crypt.crypt`, in each layout: inline in Extended JSON, offloaded in WA-CBOR, and flightbox file. For each, check that the directory holds exactly the names `cryptainerFileName(basename, format)` (with `OFFLOADED_PAYLOAD_SUFFIX` for the payload file) or `flightboxFileName(basename)`, and that `EncryptedFiles.cryptainerPath` and `payloadPath` name them. Literal expectations: `clip.crypt.json.crypt.json`, `clip.crypt.flightbox` and `.crypt.crypt.json`. Verified by these cases failing today (`clip.crypt.json`, `clip.flightbox` and `.crypt.json` are written) and the existing cases of "the file helper" passing.
- [ ] 1.2 In the same file (TS-PAR-3, requirement "Colons in Node.js basenames on Windows"), extend "refuses a basename with a colon on Windows (an alternate data stream)" to the three layouts. Add a POSIX-only case (`it.runIf(process.platform !== "win32")`) that writes `rec_20:43.crypt.json` inline. Verified by both passing today on their systems, the refusal already being implemented.
- [ ] 1.3 TS-PAR-2: check that each scenario of the rewritten requirements "Metadata as JavaScript values", "Options as a typed object" and "Limits as a typed object" has a test, mainly in `tests/shared/api.test.ts` (retired options near line 305, the tree/WA-CBOR identity near line 298) and `tests/shared/options_and_metadata.test.ts`. Add those missing, for example the `metadata` option refused at `options.metadata`. Verified by a test per scenario, all passing today.

## 2. Implementation

- [ ] 2.1 Design D1: in `ports/bindings/typescript/src/node_files.ts`, build the cryptainer and flightbox file names of `encryptToFiles` by appending the suffix to the checked `stem`, through a private helper of `src/file_names.ts` that `cryptainerFileName` and `flightboxFileName` also use after their own normalization. Do not call `cryptainerFileName(stem, ...)` or `flightboxFileName(stem)` any more. Verified by 1.1 passing, with the rest of `tests/node/files.test.ts` and `tests/shared/flightbox_files.test.ts`.

## 3. Documentation

- [ ] 3.1 Design D2: in `src/node_files.ts`, add to the JSDoc of `EncryptToFilesParameters.basename` and of `encryptToFiles` that, on Windows, a basename whose stem holds `:` is refused with the invalid-argument error at `basename`, since it would name an NTFS alternate data stream. In `ports/bindings/typescript/README.md`, paragraph on `encryptToFiles` (after the example that writes `recording.bin.crypt.cbor`), add the same sentence, and say that one suffix at most is removed (`clip.crypt.json.crypt` gives `clip.crypt.json.crypt.json`). Verified by review against the code and the requirement.
- [ ] 3.2 CHANGELOG, Development section: the Node.js helper of the TypeScript binding removes one typed suffix from a basename, as its `cryptainerFileName` and `flightboxFileName` and the Go, Java and Swift helpers do. Before, `clip.crypt.json.crypt` gave `clip.crypt.json`, and `.crypt.crypt` gave `.crypt.json` and `.flightbox`. Verified by review.

## 4. Verification

- [ ] 4.1 Run tox `typescript_flightbox` (`ports/bindings/typescript/build_and_test_typescript_bindings.sh`) on Windows, where the colon cases run, and on Linux or in WSL. Verified by no failure, the Node.js, Deno and Bun suites included.
- [ ] 4.2 Run `openspec validate fix-typescript-binding-double-suffix-and-stale-spec --strict`. Verified by it passing.
