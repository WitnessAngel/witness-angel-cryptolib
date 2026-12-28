# Ports of the flightbox encryptor

wacryptolib (`src/` at the repository root) is the reference implementation, in Python. This directory holds the
flightbox encryptor in other languages, so that devices which cannot run wacryptolib still create cryptainers that
wacryptolib, its trustees and the Authenticator app decrypt unchanged. The
[flightbox encryptor specification](../docs/flightbox_specifications/flightbox_encryptor_specification.md) describes
what every port implements, and its section 10 describes each port.

A port is of one of two kinds:

- a **reimplementation** has its own copy of the algorithm, written in its language
  ([`reimplementations/`](reimplementations/));
- a **binding** wraps the Rust library of `reimplementations/rust/`, so that it produces the bytes of the Rust library
  ([`bindings/`](bindings/README.md), whose README states the conventions shared by every binding).

| Language | Kind | Directory | Specification |
|---|---|---|---|
| MicroPython | reimplementation | [`reimplementations/micropython/`](reimplementations/micropython/) | §10.1 |
| C | reimplementation | [`reimplementations/c-language/`](reimplementations/c-language/README.md) | §10.2 |
| Rust | reimplementation | [`reimplementations/rust/`](reimplementations/rust/README.md) | §10.3 |
| Go | reimplementation | [`reimplementations/go/`](reimplementations/go/README.md) | §10.4 |
| TypeScript | binding (WebAssembly) | [`bindings/typescript/`](bindings/typescript/README.md) | §10.5 |
| Java and Kotlin | binding (JNI) | [`bindings/java/`](bindings/java/README.md) | §10.5 |
| Swift | binding (C ABI) | [`bindings/swift/`](bindings/swift/README.md) | §10.5 |

Every port but MicroPython writes three layouts: an inline cryptainer, an offloaded cryptainer with its payload file,
and a single flightbox file (`<name>.flightbox`), whose format is in
[`docs/specifications/flightbox_file_format.md`](../docs/specifications/flightbox_file_format.md). A flightbox file is
a CBOR sequence holding a label, the unfinished cryptainer (head), the payload ciphertext in chunks, and the finished
cryptainer (tail), so that a file cut by a power loss is still read, as an unfinished cryptainer with the payload
ciphertext of its whole chunks. Its documents are WA-CBOR. A writer commits the file to the storage device twice,
after the head and after the tail; the C, Rust and Go libraries commit through their destination, the Java and Swift
bindings through the output given to them, and the TypeScript binding leaves both commits to its caller (see the
[bindings README](bindings/README.md)). The file helpers and command-line tools write it under the temporary name
`<name>.flightbox~`, renamed once finished. `reimplementations/c-language/tests/interop/test_flightbox_file_interop.py`
checks that every build writes the same flightbox files.

The bindings also share these directories:

- [`bindings/native_rust_ffi/`](bindings/native_rust_ffi/) holds the native layer of the Java and Swift bindings: one
  native library over the Rust library, with a JNI edge and a C ABI edge;
- [`bindings/golden_parity_cases/`](bindings/golden_parity_cases/) holds the golden parity cases, made by the Rust test
  driver, which every binding must reproduce byte for byte;
- [`bindings/tests/`](bindings/tests/) holds the pytest check that decrypts the outputs of the bindings with wacryptolib;
- [`bindings/scripts/`](bindings/scripts/) holds the lockfile comparison between the Rust workspaces.

The status of each port (platforms built and tested, what has never been run) is kept in its own README, but that of
the MicroPython port, which has no README and is described in section 10.1 of the encryptor specification. The tests of
each port run through a tox environment (`micropython_flightbox`, `c_flightbox`, `rust_flightbox`, `go_flightbox`,
`typescript_flightbox`, `java_flightbox`, `swift_flightbox`). Those of the MicroPython port are in the main test suite
(`tests/test_micropython_port*.py`); `micropython_flightbox` runs them under CPython, and the parts that drive the port
in a subprocess also under the MicroPython interpreter of `WA_MICROPYTHON` (or `micropython` in `PATH`), which the CI
job `micropython-flightbox` requires, with the unix port of Ubuntu 24.04.
