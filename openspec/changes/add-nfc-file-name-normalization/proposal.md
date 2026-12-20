# Proposal

## Why

The same file name can be written with several Unicode code point sequences: `é` is either the precomposed U+00E9 (NFC) or `e` followed by the combining U+0301 (NFD). Some macOS components produce NFD names; Windows, Linux tools and most input methods produce NFC. Today no component of the library normalizes the names it creates: the CPython storage and CLI, and the host tools and file helpers of the flightbox ports all write names as they receive them. So a basename typed or derived on macOS and the "same" one typed on Linux give two cryptainer names with different bytes. Linux, Windows, sorting and the storage listing then treat them as two names. The interoperability suite already had to work around NFD names created by the JVM on macOS. Only passphrases are normalized (NFKC, in `keygen.py`).

## What Changes

- Names that the library or a tool creates from a caller-supplied or derived string (cryptainer basenames, `--output-basename`, names derived from an input file name, the last component of output file paths, sensor record and tar member names) are converted to Unicode NFC before use. Strings that are not valid Unicode (undecodable POSIX bytes) are kept as given.
- Paths that designate existing files to read (input files, cryptoconfs, keystores, the directory part of output paths) are never normalized, because Linux file systems compare names byte for byte.
- Name comparisons inside a CPython cryptainer storage (the warning about a cryptainer with the same basename, lookups of a cryptainer by a name that isn't found exactly) compare NFC forms. Listings keep returning actual file names, and no existing file is renamed.
- Strings stored inside cryptainers (metadata, cryptoconf fields, any authenticated data) are left untouched.
- Passphrases keep their current treatment (stripped, NFKC, UTF-8), now pinned by a requirement. Its NFKC form is not reused for names, because NFKC changes how names read (`ﬁ` becomes `fi`, `²` becomes `2`).
- The host tools of every flightbox port (C, Rust and its WASI build, Go, Java, Swift) and the file helpers of the bindings (TypeScript for Node.js, Java, Swift) apply the same rule to `--output-basename` and to basenames. The embedded C and Rust core libraries do not gain Unicode tables: they keep using names as given, and the rule is documented for their callers.
- Behaviour change, not a format change: a new cryptainer whose basename was given in NFD gets an NFC name. Existing cryptainers keep their names and stay readable.

## Capabilities

### New Capabilities
- `file-name-unicode-normalization`: the Unicode normalization form of the names that the CPython library, its CLI and the flightbox host tools and file helpers create; which strings are normalized and which are left as given (input paths, stored strings); comparison of names in storages; the NFKC passphrase rule.

### Modified Capabilities
<!-- None: the naming requirements of cryptainer-file-naming, lowercase-file-naming and the flightbox encryptor capabilities keep their text; the new capability adds the normalization step that applies before them. -->

## Impact

- CPython: `src/wacryptolib/utilities/os_utils.py` (new name helper), `cryptainer/_storage.py` (new cryptainer names, same-basename warning, lookups), `cli.py` (`encrypt` output basename, `cryptainer decrypt` and `cryptoconf` output files), `sensor.py` (record, tarfile and tar member names); tests.
- C host tools (`ports/reimplementations/c-language/tools/`): NFC through `NormalizeString` on Windows, CoreFoundation on macOS, and utf8proc elsewhere (host tools only; a new build dependency on Linux).
- Rust: `wa_flightbox_host_tools` gains the `unicode-normalization` crate (also in the wasm32-wasip1 build of the tools); the `wa_flightbox` core crate is unchanged.
- Go: the host tools use `golang.org/x/text/unicode/norm` (a new module requirement, from the same `golang.org/x` family as the current dependencies).
- Java (`java.text.Normalizer`), Swift (Foundation), TypeScript (`String.prototype.normalize`): file helpers and command-line tools.
- Docs: `docs/flightbox_specifications/flightbox_cli_specification.md` (common conventions), the naming sections of `flightbox_encryptor_specification.md`, the CHANGELOG; interop tests that create files with NFD names.
