## ADDED Requirements

### Requirement: MicroPython payload chunks are byte strings

The streaming payload encryptor of the MicroPython port SHALL accept as payload chunks only byte strings (`bytes`, `bytearray` and `memoryview`), under CPython and under MicroPython. Any other chunk SHALL be refused with the port's payload encryption error before any payload cipher layer is fed, and the encryptor SHALL then refuse every later call, as after any other error. An empty byte string SHALL stay a no-op that returns no ciphertext.

#### Scenario: An integer chunk is refused

- **WHEN** an integrator passes the integer `5` as a chunk to the payload encryptor
- **THEN** the call raises the port's payload encryption error, returns no ciphertext, and a later chunk or finalization is refused

#### Scenario: Other non-bytes chunks are refused

- **WHEN** an integrator passes a list of integers, `None` or a text string as a chunk
- **THEN** each call raises the port's payload encryption error, and no five-byte or three-byte ciphertext of zero or listed bytes is produced

#### Scenario: Byte-like chunks are accepted

- **WHEN** an integrator passes the same payload as a `bytes`, a `bytearray` or a `memoryview` chunk to three encryptors made from secrets holding the same symkeys
- **THEN** the three calls return ciphertext, and each cryptainer decrypts with wacryptolib to the payload

### Requirement: MicroPython cryptainers pass the applicable conformance checks

The test suite of the MicroPython port SHALL check every cryptainer it makes the port produce, under CPython and under MicroPython, with the cryptainer sanity check in both Python and JSON-Schema modes, with the check that each key ciphertext parses in its declared format, and by decrypting it with wacryptolib both as produced and after conversion to the WA-CBOR file format.

#### Scenario: A finished port cryptainer is checked

- **WHEN** the port, run under MicroPython, produces a cryptainer and its payload ciphertext for a cryptoconf with nested key cipher layers and a shared secret
- **THEN** the test passes the sanity check in JSON-Schema mode and the key ciphertext format check, and the cryptainer decrypts to the payload, also after a round trip through WA-CBOR

### Requirement: MicroPython memory profiling script runs to the end

The memory profiling script of the MicroPython port SHALL run every stage, cold then warm, to the end and exit with status zero under CPython and under the MicroPython unix port. It SHALL profile payload encryption through the streaming payload encryptor, with a fresh symkey for each run, and use one-shot encryption only for key wrapping.

#### Scenario: The script runs under both interpreters

- **WHEN** the test suite runs the memory profiling script under CPython, and under MicroPython when a MicroPython binary is configured
- **THEN** each run exits with status zero and prints one line for the cold run and one for the warm run of every stage

#### Scenario: A symkey is never reused across runs

- **WHEN** the script profiles the payload encryption of `AES_CBC` or `CHACHA20_POLY1305` twice
- **THEN** the warm run uses a symkey drawn for it, and no error about a reused symkey is raised
