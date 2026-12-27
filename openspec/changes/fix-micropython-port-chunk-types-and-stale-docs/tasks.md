## 1. Payload chunk types (MPY-PAR-1)

- [ ] 1.1 Add a test to `tests/test_micropython_port_aead_ciphers.py` (run under CPython and, with `WA_MICROPYTHON`, under MicroPython through its driver), for `AES_CBC` and `CHACHA20_POLY1305`: `PayloadEncryptor.encrypt()` of `5`, `[1, 2, 3]`, `None` and `"abc"` raises `PayloadEncryptionError`, and a later `encrypt(b"x")` or `finalize()` is refused; the same payload given as `bytes`, `bytearray` and `memoryview` to three encryptors gives cryptainers that wacryptolib decrypts to the payload; `encrypt(b"")` returns `b""`. Verified by the non-bytes cases failing today (5 and 3 bytes of ciphertext returned, `None` a no-op) and the byte-like cases passing.
- [ ] 1.2 Design D1: in `ports/reimplementations/micropython/src/cryptainer/payload_encryption.py`, make `PayloadEncryptor.encrypt()` raise `PayloadEncryptionError` (naming the accepted types) for a chunk that is not a `bytes`, `bytearray` or `memoryview`, inside the block that sets the failed state; make `PayloadCipherLayerEncryptor.encrypt()` test `len(chunk) == 0` for its empty-chunk shortcut. Verified by 1.1 passing under both interpreters, with the existing tests of `tests/test_micropython_port_aead_ciphers.py`.
- [ ] 1.3 Encryptor specification §10.1, item on step 2: chunks must be `bytes`, `bytearray` or `memoryview`, others being refused with `PayloadEncryptionError`; CHANGELOG, Development section: the MicroPython `PayloadEncryptor` refuses non-bytes chunks, which it encrypted as zero bytes (an int) or as listed bytes (a list). Verified by review against the code.

## 2. Memory profiling script (MPY-PAR-2)

- [ ] 2.1 Add a smoke test (design D3) to `tests/test_micropython_port_packaging.py` that runs `ports/reimplementations/micropython/profile_memory.py` with a small chunk size under CPython, and under MicroPython when `WA_MICROPYTHON` is set, with a timeout; it checks a zero exit status and a cold and a warm line for each stage. Verified by it failing today with `InvalidInputError` at "encrypt chunk AES_CBC [warm]".
- [ ] 2.2 Design D2: in `profile_memory.py`, draw a fresh symkey for each run of the `AES_CBC` and `CHACHA20_POLY1305` stages, outside the measured section, and profile a `PayloadEncryptor` made from secrets around it instead of `encrypt_bytestring`; keep `encrypt_bytestring` for the `ECIES_X25519` key wrapping stage. Verified by 2.1 passing under both interpreters.

## 3. Conformance checks of the port's output (MPY-PAR-12, MPY-PAR-11)

- [ ] 3.1 Design D4: in the tests that decrypt the port's cryptainers (`tests/test_micropython_port.py`, `tests/test_micropython_port_aead_ciphers.py`, `tests/test_micropython_port_packaging.py`), add `check_cryptainer_sanity(cryptainer, jsonschema_mode=True)`, `check_key_ciphertext_formats(cryptainer, "json")` from `tests/_compatibility_corpus.py`, and a decryption of the cryptainer after `dump_to_cbor_bytes()` and `load_from_cbor_bytes()`, with the same keystore pool. Verified by the tests passing under CPython and under MicroPython; a failure is a finding about the port's output, to be reported rather than masked.
- [ ] 3.2 Replace the comment "Steps 2 and 3, which the port does not implement yet" of `tests/test_micropython_port_packaging.py` (line 282) by one saying that step 2 is first done by wacryptolib with the port's symkeys, and step 3 (the port has none) by the test. Verified by review.

## 4. Documentation (MPY-PAR-4 to MPY-PAR-9)

- [ ] 4.1 `docs/specifications/flightbox_file_format.md` §11 (line 322): the MicroPython port implements steps 1 and 2 but writes no file layout, hence no writer (MPY-PAR-4). Verified by review against encryptor specification §10.1.
- [ ] 4.2 `ports/README.md` (lines 47-49): the status of the MicroPython port is kept in encryptor specification §10.1, and its tests run through the tox environment `micropython_flightbox` (CI job `micropython-flightbox`), which runs them under MicroPython (MPY-PAR-5). Verified by review against `tox.ini` and the CI workflow.
- [ ] 4.3 Encryptor specification §10.7, first paragraph: the MicroPython port is not in the table; its API is described in §10.1 (MPY-PAR-6). §10 member table: add `MAX_SHARED_SECRET_SHARD_COUNT`, an int of at most 30 read by the core before any random draw (MPY-PAR-7). Verified by review against `openspec/specs/flightbox-encryptor-api/spec.md` and `_flightbox.py`.
- [ ] 4.4 Encryptor specification §3.5: replace the heading "ML_KEM_768 (post-quantum, CPython only for now)" by one listing no implementation, or the implementations that have it (CPython, C, Rust, Go and the bindings); §10.1: list the absence of `ML_KEM_768` next to that of `AES_EAX` (MPY-PAR-8). Verified by review against the §10.6 table.
- [ ] 4.5 Encryptor specification §10.1: add `PayloadEncryptionError` to the list of error classes, and say that the port sets no bound on key ciphertext sizes and does not wipe symkeys and secrets after use, which stay in memory until garbage collected (rule 12 of §11.1) (MPY-PAR-9). Verified by review against `payload_encryption.py` and `input_validation.py`.
- [ ] 4.6 CHANGELOG, Development section: the documentation corrections of 4.1 to 4.5, in one line. Verified by review.

## 5. Verification

- [ ] 5.1 Run tox `micropython_flightbox` on Windows, and in WSL with `WA_MICROPYTHON` set to the MicroPython 1.22.2 unix port and `WA_REQUIRE_MICROPYTHON=1`. Verified by no failure other than ones foreign to this change, recorded with their cause.
- [ ] 5.2 Run `ports/reimplementations/micropython/main.py` under MicroPython. Verified by it ending without error.
- [ ] 5.3 Run `openspec validate fix-micropython-port-chunk-types-and-stale-docs --strict`. Verified by it passing.
