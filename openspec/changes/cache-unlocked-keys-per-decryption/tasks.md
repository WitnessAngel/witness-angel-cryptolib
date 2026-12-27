## 1. Passphrase checks and bound in the trustee API (D5)

- [x] 1.1 Add `TooManyPassphrasesError(ValidationError)` to `src/wacryptolib/exceptions.py`; verify in
  `tests/test_wacryptolib_jsonrpc_client.py` that `exception_mapper` maps its status slugs back to it, and that a
  mapper built without it (an older client) gives `ValidationError`
- [x] 1.2 In `src/wacryptolib/trustee.py`, add `DEFAULT_MAX_PASSPHRASE_COUNT = 10`, the keyword-only
  `max_passphrase_count` argument of `TrusteeApi.__init__()` (`None` disables), and `_check_passphrases()`, which
  replaces the two `assert isinstance(passphrases, ...)`; call it in `decrypt_with_private_key()` after
  `_normalize_algo()` and before `_check_keypair_authorization()`, and in `request_decryption_authorization()` before
  its loop; verify with 1.4
- [x] 1.3 In `get_trustee_proxy()` (`src/wacryptolib/cryptainer/_base.py`), build the local keyfactory `TrusteeApi` and
  the authenticator `ReadonlyTrusteeApi` with `max_passphrase_count=None`; verify with 1.4
- [x] 1.4 Tests in `tests/test_wacryptolib_trustee.py`: 10 passphrases accepted and 11 refused by both methods with
  `TooManyPassphrasesError` naming the limit, with a monkeypatched keystore `get_private_key()` and
  `load_asymmetric_key_from_pem_bytestring()` proving that nothing was fetched nor loaded; a limit of 20 accepts 15;
  `None` accepts 30; a str, a bytes, a dict and a list holding an int refused with `ValidationError`, also under
  `python -O` (subprocess run); a proxy from `get_trustee_proxy()` for a local and an authenticator trustee accepts 30
- [x] 1.5 Docstrings of `TrusteeApi`, `decrypt_with_private_key()` and `request_decryption_authorization()`: the limit,
  its error, and that local proxies have none; CHANGELOG, Development section: a **BREAKING** entry for the limit and
  the new exception

## 2. Unlocked key cache in the trustee (D1, D3, D4)

- [x] 2.1 In `src/wacryptolib/trustee.py`, add `UnlockedKeyCache` (lookup, store of a key or of a failure with its
  passphrase tuple, `clear()`, context manager clearing on exit) and the keyword-only `unlocked_key_cache` argument of
  `TrusteeApi.__init__()`, documented as valid for one call only
- [x] 2.2 Rework `_decrypt_private_key_pem_with_passphrases()`: remove duplicate passphrases keeping order; with a
  cache, return a cached key, or raise a new `KeyLoadingError` with the same message for a cached failure of the same
  passphrase tuple, before fetching the PEM; store successes and `KeyLoadingError` failures, not `KeyDoesNotExist` nor
  `AlgorithmNotSupported`; keep the authorization check before the lookup in `decrypt_with_private_key()`
- [x] 2.3 `request_decryption_authorization()` uses the object's cache, else a local `UnlockedKeyCache` cleared in a
  `finally`
- [x] 2.4 Tests in `tests/test_wacryptolib_trustee.py`, counting calls of `trustee.load_asymmetric_key_from_pem_bytestring`
  and of `hashlib.pbkdf2_hmac`: "bad", "bad", "good" derives twice; with a cache, two `decrypt_with_private_key()`
  calls on one key derive once, and two failing calls raise the same message and derive once per passphrase; the
  authorization check runs on a cache hit (monkeypatched `_check_keypair_authorization()` raising
  `AuthorizationError` on the second call); a trustee without cache derives again on each call and its `__dict__`
  holds no key afterwards; an authorization request listing a keypair twice derives once, reports it twice as
  accepted, and leaves no cache on the object
- [x] 2.5 Docstring of `TrusteeApi`: what is cached and for how long; `docs/cryptolib_concepts.rst`, section on
  trustees: passphrases are tried on each key once per decryption call, and services accept 10 per request by
  default

## 3. Per-call cache in the decryptor (D2, D6)

- [x] 3.1 In `src/wacryptolib/cryptainer/_decryptor.py`, create `unlocked_key_caches` in `decrypt_payload()`, run its
  body in `try`/`finally` clearing each cache then the dict, and pass it to `_decrypt_single_payload_cipher_layer()`,
  `_iter_decrypted_keys_through_multiple_layers()`, `_iter_decrypted_keys_through_single_layer()`,
  `_decrypt_shared_secret_key()` and `_decrypt_with_asymmetric_cipher()`
- [x] 3.2 In `_decrypt_with_asymmetric_cipher()`, take `unlocked_key_caches.setdefault(trustee_id, UnlockedKeyCache())`
  for non-JSON-RPC trustees and pass it to `get_trustee_proxy(..., unlocked_key_cache=...)`, which ignores it for
  JSON-RPC trustees; catch `TooManyPassphrasesError` before `trustee_failure_errors` with the entry of D6
- [x] 3.3 Test of the KDF count, in `tests/test_wacryptolib_cryptainer.py`: the cryptainer of the proposal (3 payload
  layers, each a 2-of-2 shared secret of RSA_OAEP shards under one passphrase-protected authenticator key) decrypted
  with 3 passphrases, the right one last, decrypts with 4 key loads and 3 `hashlib.pbkdf2_hmac` calls (24 and 18
  before); the same with 30 common passphrases decrypts (no local limit)
- [x] 3.4 Test of error reporting: wrong passphrases only give, as before, one "Could not load private key" entry per
  shard with the same text, then the shared secret failure entry, with one derivation per passphrase in total;
  two authenticators holding the same keychain uid and algo with distinct passphrases both decrypt their shards
- [x] 3.5 Test that nothing stays cached: record every `UnlockedKeyCache` created (monkeypatched class) and the key
  objects returned by the loader (`weakref.ref`); after a successful decryption, after a decryption whose payload
  decryption raises a monkeypatched `RuntimeError` after the keys were unlocked, and after two decryptions in a row
  with the same `CryptainerDecryptor`, every cache is empty, the decryptor's `__dict__` holds none, and after
  `gc.collect()` every key reference is dead (pycryptodome backend; the fallback checks the caches only); the second
  decryption unlocks the key again
- [x] 3.6 Test of the remote refusal: a mocked JSON-RPC trustee raising `TooManyPassphrasesError` gives the D6 entry
  naming the trustee, and the decryption goes on with the other key ciphertexts
- [x] 3.7 Docstrings of `decrypt_payload()` and `decrypt_payload_from_cryptainer()`: each key is unlocked once per call
  and dropped at its end; CHANGELOG, Development section: the cache, its scope, and the measured gain (18 derivations
  to 3 in the example above)

## 4. Verification

- [x] 4.1 Run `tox -e py313` and `tox -e py311-fallback` on Windows. Done 2026-12-27 on Windows at `84d574d`: py313 2065 passed, 7 skipped; py311-fallback 1671 passed, 71 skipped, 330 deselected; in both, the only failure is the known `test_micropython_vendored_copies_are_verbatim` (stale vendored `lib/hpke_x25519_seal.py`, not part of this change).
- [x] 4.2 Rerun the measurement of the proposal and check that it shows 4 key loads and about 0.7 s instead of 24 and
  4.0 s
- [x] 4.3 Mark CPY-28 as fixed in `___CODE_REVIEW_REMAINING_FINDINGS.md`
