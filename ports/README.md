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

The bindings also share these directories:

- [`bindings/native_rust_ffi/`](bindings/native_rust_ffi/) holds the native layer of the Java and Swift bindings: one
  native library over the Rust library, with a JNI edge and a C ABI edge;
- [`bindings/golden_parity_cases/`](bindings/golden_parity_cases/) holds the golden parity cases, made by the Rust test
  driver, which every binding must reproduce byte for byte;
- [`bindings/tests/`](bindings/tests/) holds the pytest check that decrypts the outputs of the bindings with wacryptolib;
- [`bindings/scripts/`](bindings/scripts/) holds the lockfile comparison between the Rust workspaces.

The status of each port (platforms built and tested, what has never been run) is kept in its own README, and its
tests run through a tox environment (`c_flightbox`, `rust_flightbox`, `go_flightbox`, `typescript_flightbox`,
`java_flightbox`, `swift_flightbox`; the MicroPython port is tested by the main test suite, under `tests/`).
