## Context

See proposal.md, Why. The port runs the CPython core (`src/cryptainer/_flightbox.py`) verbatim for step 1, and its own `PayloadEncryptor` (`src/cryptainer/payload_encryption.py`) for step 2: one `PayloadCipherLayerEncryptor` per payload cipher layer, each wrapping a cipher context of `FlightboxUtilitiesImpl`. `PayloadEncryptor.encrypt()` and `finalize()` already set a failed state on any exception, after which every call is refused. The port's tests (`tests/test_micropython_port*.py`) run each case under CPython and, when `WA_MICROPYTHON` names a MicroPython binary, under MicroPython through driver scripts, then check the output with wacryptolib.

## Goals / Non-Goals

**Goals:**
- A non-bytes chunk is refused under both interpreters, with the port's error class and before any layer changes state.
- `profile_memory.py` runs to the end and measures the code paths integrators use.
- The checks of §12.2 that apply to a port with no file layout run on the port's output.
- The documentation says what the port implements and does not.

**Non-Goals:**
- Single use of the secrets across encryptors, the extjson writer's stack use, the error category of malformed keystore entries and missing features (arbitration items of the report).
- Byte-exact JSON (check 2 of §12.2, documented as not followed) and threshold subsets of check 4 (the test keystores give every shard trustee the same keys, so withholding one trustee proves nothing).

## Decisions

### D1. Type check in `PayloadEncryptor.encrypt()`, before the layers

`PayloadEncryptor.encrypt()` checks `isinstance(chunk, (bytes, bytearray, memoryview))` before feeding the first layer, and raises `PayloadEncryptionError` otherwise; the existing exception handler sets the failed state. `PayloadCipherLayerEncryptor.encrypt()` keeps its empty-chunk shortcut but tests `len(chunk) == 0` rather than truthiness, so that it no longer hides a wrong type when used alone. Alternatives: raising `TypeError` like wacryptolib (rejected: §10.1 says every error of the port is a `FlightboxError` subclass, and `PayloadEncryptionError` is the class of step 2); converting with `bytes(chunk)` only for byte-like objects through the buffer protocol (rejected: `bytes(5)` and `bytes([1, 2, 3])` are exactly the conversions to forbid, and MicroPython has no reliable way to ask whether an object supports the buffer protocol other than the type test). `memoryview` exists on the MicroPython builds the port supports (the vendored pyaes is patched for it).

### D2. Fresh keys per profiled run

`run_stage()` takes a factory: each run (cold, warm) calls it, so the symmetric stages draw a new symkey with `generate_symkey()` and create a new `PayloadEncryptor` from secrets built around it. The asymmetric stage (`ECIES_X25519` key wrapping) keeps `encrypt_bytestring`, which is its intended use. The key draw is done outside the measured section, so the figures are those of encryption only. Alternative: one run per stage (rejected: the cold/warm pair is how the script separates import and allocation costs).

### D3. A smoke test for the script

A test runs `profile_memory.py` under CPython (always) and under MicroPython (when `WA_MICROPYTHON` is set), with a timeout, and checks a zero exit status and one output line per stage. The figures themselves are not checked, since they depend on the interpreter build.

### D4. Conformance checks in the existing driver tests

The tests that already decrypt the port's cryptainers add `check_cryptainer_sanity(cryptainer, jsonschema_mode=True)`, `check_key_ciphertext_formats(cryptainer, "json")` from `tests/_compatibility_corpus.py` (the port writes `json` key ciphertexts only), and a decryption of `load_from_cbor_bytes(dump_to_cbor_bytes(cryptainer))` (`wacryptolib.utilities.wacbor`) with the same keystore pool, which is what `flightbox convert-format` does to an inline cryptainer. No new driver is needed.

### D5. Documentation only where the code is already right

§3.5, §10, §10.1, §10.7, `flightbox_file_format.md` §11 and `ports/README.md` are corrected to match the code as it is; no code change follows from them. The §10 member table gains `MAX_SHARED_SECRET_SHARD_COUNT` with its contract (an int, at most 30, read by the core before any random draw).

## Risks / Trade-offs

- [An integrator passes `str` chunks on MicroPython, where `bytes(str)` failed already, or passes an object that supports the buffer protocol but is none of the three types] → It is now refused; the message names the accepted types, and the CHANGELOG states the change.
- [The smoke test lengthens the MicroPython test run] → The script handles small inputs; the test runs it once per interpreter with a timeout of a few minutes.
- [The JSON-Schema check may reject something the Python check accepted] → That would be a real finding about the port's output; the test would show it before the change is merged.
