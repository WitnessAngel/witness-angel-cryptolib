## Why

The parity review of the MicroPython port (`___REVIEW_PARITY_MICROPYTHON.md`, 2026-12-27, commit 095181ed) found two faults in the port's code, a gap in its tests and several documentation statements that disagree with the code. The correct behaviour is already set by the encryptor specification (§7, §10, §10.1, §12.2), by wacryptolib and by the other ports:

- **MPY-PAR-1 (P3, run).** `PayloadCipherLayerEncryptor.encrypt()` (`ports/reimplementations/micropython/src/cryptainer/payload_encryption.py:49-55`) returns `b""` for any false chunk and otherwise encrypts `bytes(chunk)`. Measured under CPython and under the MicroPython 1.22.2 unix port: `PayloadEncryptor.encrypt(5)` encrypts five zero bytes and returns 5 bytes of ciphertext, `encrypt([1, 2, 3])` encrypts those three bytes, and `encrypt(None)` is a silent no-op. wacryptolib's `PayloadEncryptionPipeline.encrypt_chunk()` refuses an int, a list and a str with `TypeError`. An integrator who passes a length or a wrong object by mistake gets a valid cryptainer of the wrong payload, with no error.
- **MPY-PAR-2 (P3, run).** `ports/reimplementations/micropython/profile_memory.py` runs each stage twice (cold, then warm) with the same `key_dict`; since `encrypt_bytestring` refuses a symkey reused with its nonce or IV, the script stops with `InvalidInputError` at "encrypt chunk AES_CBC [warm]", under CPython and under MicroPython. It also profiles payload chunks through `encrypt_bytestring`, which §7 reserves for key wrapping, instead of `PayloadEncryptor`.
- **MPY-PAR-4 (P3, read).** `docs/specifications/flightbox_file_format.md` §11 (line 322) says that the port "only implements step 1 of the encryptor" and "has no ciphertext to stream". It has implemented step 2 since `PayloadEncryptor` was added; it has no writer because it writes no file layout.
- **MPY-PAR-5 (P3, read).** `ports/README.md` (lines 47-49) says that the status of each port is kept in its own README, which the MicroPython port does not have (its status is §10.1), and that it "is tested by the main test suite", omitting the tox environment `micropython_flightbox` and the CI job `micropython-flightbox`.
- **MPY-PAR-6 (P3, read).** §10.7 compares the encryptor API of C, Rust, Go, TypeScript, Java and Swift without saying that the MicroPython port is outside the table and where its API is described (§10.1), as the main spec `flightbox-encryptor-api` does.
- **MPY-PAR-7 (P3, read).** The member table of §10 lists what the core calls on its `FlightboxUtilities` object but omits `MAX_SHARED_SECRET_SHARD_COUNT`, which the core reads (`_flightbox.py:245-247`) and every implementation of the interface must provide.
- **MPY-PAR-8 (P3, read).** The §3.5 heading reads "ML_KEM_768 (post-quantum, CPython only for now)", while C, Rust, Go and the three bindings implement it; and §10.1 lists the absence of `AES_EAX` but not that of `ML_KEM_768`.
- **MPY-PAR-9 (P3, read).** §10.1 lists the port's error classes without `PayloadEncryptionError`, and does not say that the port sets no bound on key ciphertext sizes nor wipes secrets after use (rule 12 of §11.1 asks implementations to say so).
- **MPY-PAR-11 (P3, read).** `tests/test_micropython_port_packaging.py:282` says "Steps 2 and 3, which the port does not implement yet"; step 2 is implemented.
- **MPY-PAR-12 (P3, read).** The port's tests check its cryptainers with `check_cryptainer_sanity()` in Python mode only. They do not run check 1 of §12.2 in JSON-Schema mode, check 3 (`check_key_ciphertext_formats()`), nor the decryption after conversion to the other file format of check 4.

## What Changes

- `PayloadEncryptor.encrypt()` accepts only `bytes`, `bytearray` and `memoryview` chunks. Any other chunk is refused with `PayloadEncryptionError` before any cipher layer is fed, and the encryptor enters its failed state, as for any other error of `encrypt()`. An empty byte string is still a no-op.
- `profile_memory.py` draws a fresh symkey for each run of the symmetric stages, profiles payload chunks through `PayloadEncryptor`, and is run by a new smoke test under CPython and under MicroPython.
- The port's tests run checks 1, 3 and 4 of §12.2 on the cryptainers the port produces, under CPython and under MicroPython: `check_cryptainer_sanity(jsonschema_mode=True)`, `check_key_ciphertext_formats()`, and decryption after a round trip through WA-CBOR.
- Documentation: encryptor specification §3.5 heading, §10 member table (`MAX_SHARED_SECRET_SHARD_COUNT`), §10.1 (no `ML_KEM_768`, `PayloadEncryptionError`, no key ciphertext size bound, secrets not wiped), §10.7 (MicroPython outside the table, see §10.1); `flightbox_file_format.md` §11; `ports/README.md`; the stale test comment; CHANGELOG.
- Three ADDED requirements of `micropython-flightbox-encryptor`: payload chunks must be byte strings, the port's cryptainers pass the checks of §12.2 named above, and the memory profiling script runs to the end.

No format or API signature change. A call that passed a non-bytes chunk now raises instead of encrypting a wrong payload.

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `micropython-flightbox-encryptor`: the types of payload chunks accepted by the streaming payload encryptor, the conformance checks run on the port's output, and the memory profiling script.

## Impact

- Code: `ports/reimplementations/micropython/src/cryptainer/payload_encryption.py` (`PayloadEncryptor.encrypt()`, `PayloadCipherLayerEncryptor.encrypt()`), `ports/reimplementations/micropython/profile_memory.py`.
- Tests: `tests/test_micropython_port.py`, `tests/test_micropython_port_aead_ciphers.py`, `tests/test_micropython_port_packaging.py` (each test runs under CPython and, with `WA_MICROPYTHON`, under MicroPython).
- Docs: `openspec/specs/micropython-flightbox-encryptor/spec.md` (through this change's delta), `docs/flightbox_specifications/flightbox_encryptor_specification.md` §3.5, §10, §10.1, §10.7, `docs/specifications/flightbox_file_format.md` §11, `ports/README.md`, CHANGELOG.
- Order: independent of `bound-micropython-input-tree-size` (implemented, not archived), which adds other requirements to the same capability and changes the input checks, not step 2.
- Not in this change (arbitration items of the report): the stack used by the extjson writer for deep metadata (MPY-PAR-3), single use of the secrets by `PayloadEncryptor` (MPY-PAR-10), the error category of malformed keystore entries (MPY-PAR-13), and the missing features (MPY-PAR-14).
