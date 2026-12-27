## Why

Review finding CPY-28: a passphrase-protected private key is unlocked again for each key ciphertext that needs it, and
each unlock tries every passphrase. `TrusteeApi._decrypt_private_key_pem_with_passphrases()` (`trustee.py:147-164`)
tries `None` then each passphrase, and keeps nothing. `CryptainerDecryptor._decrypt_with_asymmetric_cipher()` builds a
new trustee proxy (`get_trustee_proxy()`) and calls `decrypt_with_private_key()` once per key ciphertext. Each wrong or
right passphrase costs one PBKDF2-HMAC-SHA256 derivation of 600,000 iterations (`PEM_PBKDF2_ITERATIONS` in
`_crypto_backend/pycryptodome.py` and `fallback/pem.py`), about 0.2 s on a desktop core. So a cryptainer with N key
ciphertexts under one key, decrypted with P passphrases, costs up to N×P derivations.

Measured on 2026-12-25 (`.tox/py313`, pycryptodome backend): PBKDF2 alone takes 0.20 s, a PEM load with a wrong or right
passphrase 0.21 s, with `None` under 1 ms. A cryptainer of 3 payload layers, each a 2-of-2 shared secret of RSA_OAEP
shards under one authenticator key (N = 6), decrypted with 3 passphrases, the right one last, makes 24 key loads,
18 derivations, and takes 4.0 s. Unlocking each key once would make 4 loads and 3 derivations.

The trustee API also accepts any number of passphrases from a remote caller. A request with 1,000 passphrases costs
about 200 s of CPU per key, before any authorization by the key owner.

The maintainer decided on 2026-12-25 to cache unlocked keys for one decryption call only, never longer, and to bound
the passphrase list server-side.

## What Changes

- A decryption call (`CryptainerDecryptor.decrypt_payload()`, and through it `decrypt_payload_from_cryptainer()` and
  `CryptainerStorage.decrypt_cryptainer_from_storage()`) unlocks each passphrase-protected private key of a local or
  imported trustee at most once. The unlocked keys are kept in a cache owned by that call, and dropped when it returns
  or raises.
- A failed unlock is remembered for the call too, with the passphrases it tried. A later key ciphertext under the same
  key gets the same `KeyLoadingError` message, so the operation report keeps one "Could not load private key" entry
  per key ciphertext, as today.
- Duplicate passphrases in one list are tried once.
- `TrusteeApi.request_decryption_authorization()` unlocks each keypair of one request at most once.
- No cache outlives a call. A `TrusteeApi` built without a cache, such as the module-level `SQL_TRUSTEE_API` of the
  server, never caches.
- **BREAKING** (for callers of `TrusteeApi` with long lists): `TrusteeApi.decrypt_with_private_key()` and
  `request_decryption_authorization()` refuse more than 10 passphrases by default, with a new
  `TooManyPassphrasesError` (a `ValidationError`), before any key is fetched or derived. They refuse a passphrase list
  which is not a list or tuple of str or bytes the same way, instead of an `assert`. The limit is a constructor
  argument; `None` disables it.
- The trustee proxies that `get_trustee_proxy()` builds for local keyfactory and authenticator trustees have no limit:
  the caller holds these keys and pays the cost. Remote JSON-RPC trustees apply their own limit; the decryptor reports
  their refusal as an error entry naming the trustee.

Out of scope:

- Caching across calls, or in the server for longer than one RPC request. One `decrypt_with_private_key` request
  carries one cipherdict, so a server unlocks at most one key per request.
- A batch RPC method for several cipherdicts.
- Wiping key memory: Python can only drop references.
- Bounding the number of keypair identifiers of an authorization request.
- The response keys of revelation requests (`_decrypt_with_local_private_key()`), which are not passphrase-protected.

## Capabilities

### New Capabilities

- `trustee-private-key-unlocking`: how trustees unlock passphrase-protected private keys: the passphrases tried, the
  scope and lifetime of the cache of unlocked keys, the errors reported, and the bound on passphrases per request.

### Modified Capabilities

(none: no existing spec covers trustees or the unlocking of private keys)

## Impact

- Code: `src/wacryptolib/trustee.py` (`UnlockedKeyCache`, `TrusteeApi.__init__()`,
  `_decrypt_private_key_pem_with_passphrases()`, `decrypt_with_private_key()`, `request_decryption_authorization()`,
  the passphrase check), `src/wacryptolib/exceptions.py` (`TooManyPassphrasesError`),
  `src/wacryptolib/cryptainer/_base.py` (`get_trustee_proxy()`), `src/wacryptolib/cryptainer/_decryptor.py`
  (`decrypt_payload()` and the methods down to `_decrypt_with_asymmetric_cipher()`).
- Servers: `waserver`'s `SqlTrusteeApi` (other repository) drops passphrases before calling the base class, so it is
  unaffected. Servers exposing `TrusteeApi` itself get the limit.
- Performance: a decryption with P passphrases costs at most P derivations per distinct key, instead of P per key
  ciphertext.
- Tests: `tests/test_wacryptolib_trustee.py`, `tests/test_wacryptolib_cryptainer.py`.
- Docs: `docs/cryptolib_concepts.rst` (trustees and passphrases), CHANGELOG (Development section).
- Coordination: `limit-cryptoconf-nesting-and-size` bounds the nesting of new cryptainers, not N for existing ones, and
  touches only encryption. `refuse-cryptainer-overwrite`, `keep-unfinished-cryptainers-for-recovery` and
  `write-cli-outputs-through-temporary-files` touch no decryption code here. Nothing here contradicts them.
