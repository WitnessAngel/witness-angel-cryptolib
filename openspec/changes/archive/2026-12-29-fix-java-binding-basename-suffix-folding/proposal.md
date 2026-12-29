## Why

The parity review of the Java binding (`___REVIEW_PARITY_JAVA.md`, 2026-12-27, commit f9ed6cef) found one correctness fault and one divergence in the library helpers, and two documentation statements that disagree with the code. The correct behaviour is already fixed by the encryptor specification (rule 14 of §11.1, §10.7), by CLI specification §3.3 and by the other ports:

- **JV-PAR-1 (P2, run).** `CryptainerFiles.normalizeCryptainerBasename()` (`ports/bindings/java/flightbox/src/main/java/org/witnessangel/flightbox/CryptainerFiles.java`) lowercases the whole basename with `toLowerCase(Locale.ROOT)` and only looks for a suffix when the lowercase string has the same length as the basename. A character whose lowercase form is longer, such as U+0130 (`İ`, lowercased to `i` followed by U+0307), therefore turns off suffix stripping for the whole name. Measured on Windows with the 0.1.0 JAR: `normalizeCryptainerBasename("İzmir.crypt")` returns `İzmir.crypt`, and `encryptToFiles` with the basename `İzmir.crypt` writes `İzmir.crypt.crypt.cbor` and `İzmir.crypt.crypt.cbor.payload` in the offloaded WA-CBOR layout, and `İzmir.crypt.flightbox` in the flightbox file layout. Go, Swift and every host tool, the Java one included (`HostTools.buildStem`), give `İzmir.crypt.cbor` and `İzmir.flightbox`. The suffixes are matched in ASCII letter case only (CLI specification §3.3, rule 2: "Only ASCII letters are folded").
- **JV-PAR-5 (P3, read).** The public `normalizeCryptainerBasename` of Go (`ports/reimplementations/go/flightbox/files.go`), TypeScript (`ports/bindings/typescript/src/file_names.ts`) and Swift (`normalizedCryptainerBasename`, `ports/bindings/swift/Sources/WAFlightbox/CryptainerFiles.swift`) converts the basename to Unicode NFC before stripping the suffix, as rule 14 of §11.1 asks of names built from caller strings. The Java one does not, so it returns an NFD basename decomposed. File names agree in every port, since Java's `cryptainerFileName`, `flightboxFileName` and `encryptToFiles` convert first; only the string returned by the public helper differs.
- **JV-PAR-2 (P3, read).** The requirement "Java cryptainer files" of `java-flightbox-bindings` and `ports/bindings/java/README.md` (section on `CryptainerFiles.encryptToFiles`) list only `.crypt`, `.crypt.json` and `.crypt.cbor` as the suffixes the helper strips. The code, the same README further down, encryptor specification §10.7 and CLI specification §3.3 also strip `.flightbox`, in any letter case and for every layout, so that the basename `Clip.flightbox` gives `Clip.crypt.cbor` in WA-CBOR. The spec and that README paragraph are behind the code.
- **JV-PAR-3 (P3, read).** Encryptor specification §10.5 says that the Java layer "returns" the payload ciphertext of each call and the cryptainer document "as `byte[]`". §10.7 and `ports/bindings/README.md` say otherwise, as the code does: the Java layer writes the payload ciphertext to the `OutputStream` given to `createOffloaded`, during each chunk call and at finalization, and `finalizeCryptainer()` returns a `FinishedCryptainer`. Only the JNI layer returns `byte[]`.

## What Changes

- `CryptainerFiles.normalizeCryptainerBasename()` compares the end of the basename with each suffix in ASCII letter case only, whatever the other characters of the name: `İzmir.crypt` gives `İzmir`. A non-ASCII letter that Unicode case rules map to an ASCII letter (U+0130 `İ`, U+0131 `ı`, U+212A KELVIN SIGN) does not match the ASCII letter of a suffix, so `Clip.FLİGHTBOX` stays unchanged, as in Go and Swift. `cryptainerFileName`, `flightboxFileName` and `encryptToFiles` use it and are fixed with it.
- `CryptainerFiles.normalizeCryptainerBasename()` converts the basename to NFC first, with the existing `nfcName()` (a basename holding an unpaired surrogate is used as given), like the other bindings.
- A new requirement of `java-flightbox-bindings`, "Java basename suffixes", lists `.flightbox` with the three cryptainer suffixes, states the ASCII folding and the NFC result of the public helper, with scenarios for `İzmir.crypt`, `Clip.FLIGHTBOX` and an NFD basename. The requirement "Java cryptainer files" is not rewritten: its description is longer than the 500 characters that `openspec validate --strict` accepts in a delta.
- `ports/bindings/java/README.md` lists `.flightbox` in its paragraph on the naming rules of `encryptToFiles`; encryptor specification §10.5 says that the Java layer writes the payload ciphertext to the `OutputStream` given at creation and returns the document in a `FinishedCryptainer`.

No format, API signature or status change. File names differ only for basenames holding a character whose lowercase form is longer than itself, which were misnamed before; `normalizeCryptainerBasename` returns NFC strings.

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `java-flightbox-bindings`: the suffixes stripped from basenames by the file helpers, their letter case matching, and the Unicode form returned by the normalization helper.

## Impact

- Code: `ports/bindings/java/flightbox/src/main/java/org/witnessangel/flightbox/CryptainerFiles.java` (`normalizeCryptainerBasename()`, `fileNameStem()`).
- Tests: `ports/bindings/java/flightbox/src/portableTest/java/org/witnessangel/flightbox/CryptainerFilesTest.java` (also run as Android instrumented tests).
- Docs: `openspec/specs/java-flightbox-bindings/spec.md` (through this change's delta), `ports/bindings/java/README.md`, `docs/flightbox_specifications/flightbox_encryptor_specification.md` §10.5, CHANGELOG. CLI specification §7 gains no row.
- Order: independent of the pending changes. `fix-java-host-tools-windows-names-and-chunk-size` changes the Java host tools, not the library helpers, and adds other requirements to the same capability.
