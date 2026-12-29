## Context

See proposal.md for the findings. In `ports/bindings/java/flightbox/src/main/java/org/witnessangel/flightbox/CryptainerFiles.java`, `normalizeCryptainerBasename()` computes `basename.toLowerCase(Locale.ROOT)`, then, only when that string has the length of the basename, returns the basename without the first suffix of `STRIPPED_SUFFIXES` that the lowercase string ends with. The length test protects the `substring` from index shifts, at the price of turning stripping off. `fileNameStem()`, used by `cryptainerFileName`, `flightboxFileName` and `encryptToFiles`, converts the basename to NFC first, then calls it.

The Java host tools already fold in ASCII only (`HostTools.equalsIgnoringAsciiCase`, used by `buildStem`), as Go (`endsWithIgnoringASCIICase`) and Swift (`asciiLowercased` over the UTF-8 bytes) do in their helpers. The library module cannot use `HostTools`, which belongs to `flightbox-host-tools`.

## Goals / Non-Goals

**Goals:**
- The Java helpers give the file names of the other ports and of the Java host tools for every basename.

- `normalizeCryptainerBasename` returns what the Go, TypeScript and Swift helpers return.

**Non-Goals:**
- The native library search order of desktop JVMs (JV-PAR-4), an arbitration item of the report.
- The Windows colon of `encryptToFiles` basenames, refused today by `java.nio.file` with an `InvalidPathException` (an `IllegalArgumentException`) before any file is created.

## Decisions

### D1. ASCII comparison of the tail

For each suffix, `normalizeCryptainerBasename()` checks that the basename is at least as long as the suffix, then compares its last `suffix.length()` UTF-16 units with the suffix, one unit at a time, folding only `A` to `Z` of the basename to lowercase. The suffixes are ASCII and start with a dot, so a match never cuts a surrogate pair, and the cut is `basename.substring(0, basename.length() - suffix.length())`. The order of `STRIPPED_SUFFIXES` is kept, `.crypt.json` and `.crypt.cbor` before `.crypt`, and one suffix at most is removed.

Alternatives: `String.regionMatches(true, ...)` folds through `Character.toUpperCase` and `toLowerCase`, so `ı` (U+0131) and `İ` (U+0130) would match `i`, and the Kelvin sign `k`: a name such as `Clip.FLİGHTBOX` would lose its last ten characters, unlike in Go and Swift. Keeping `toLowerCase(Locale.ROOT)` and mapping indexes back is more code for the same result. A private helper of a few lines in `CryptainerFiles` is enough; it is not shared with `HostTools`, which lives in another module.

### D2. NFC in the public helper

`normalizeCryptainerBasename()` starts with `nfcName(basename)`, which returns the name unchanged when it is already in NFC or holds an unpaired surrogate, then strips the suffix. `fileNameStem()` then calls it on the basename directly, without its own `nfcName()` call, so that the conversion is made once. The cut stays valid: NFC never composes a character with the dot that starts a suffix, nor changes ASCII letters.

### D3. Tests

In `CryptainerFilesTest.java` (portable tests, also run on Android):
- `normalizeCryptainerBasename` of `Cafe` followed by U+0301 and `.crypt` gives `Caf` followed by U+00E9, and the existing `cryptainerFileNamesAreInNfc` cases pass unchanged;
- `normalizeCryptainerBasename("İzmir.crypt")` and `("İzmir.CRYPT.CBOR")` give `İzmir`, `("Straße.Flightbox")` gives `Straße`;
- `("Clip.FLİGHTBOX")` and `("Clip.flıghtbox")` (U+0131) stay unchanged;
- `cryptainerFileName("İzmir.crypt", DocumentFormat.CBOR)` gives `İzmir.crypt.cbor`, and `flightboxFileName("İzmir.crypt")` gives `İzmir.flightbox`;
- `encryptToFiles` with the basename `İzmir.crypt`, offloaded in WA-CBOR, writes `İzmir.crypt.cbor` and `İzmir.crypt.cbor.payload` in the given directory.

The existing cases of `basenamesAreNormalizedInAnyLetterCase` stay as they are.

## Risks / Trade-offs

- [A caller relying on the old names of basenames holding such characters] → the old names were wrong, and such names are rare (Turkish capital dotted I, a few Greek and ligature characters); the CHANGELOG states the change.
