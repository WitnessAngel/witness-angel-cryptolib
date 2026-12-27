## Context

See proposal.md for why. Current state:

- `src/wacryptolib/trustee.py`: `TrusteeApi(keystore)` holds only its keystore.
  `_decrypt_private_key_pem_with_passphrases()` (lines 147-164) loops over `[None] + list(passphrases)` and calls
  `load_asymmetric_key_from_pem_bytestring()` for each, keeping nothing. `decrypt_with_private_key()` (258-304)
  normalizes the algo, checks the authorization, fetches the PEM, unlocks it and decrypts one cipherdict.
  `request_decryption_authorization()` (166-256) unlocks each listed keypair to check the passphrases. Both only
  `assert` that passphrases are a list or tuple, so with `python -O` a string is split into characters.
- The review cited lines 110-117; the code has moved, the behaviour is the one described. There is no cache anywhere
  in this repository.
- Cost of one attempt (`_crypto_backend/pycryptodome.py:_decrypt_pkcs8_from_pem()`, `fallback/pem.py:decrypt_pkcs8()`):
  PBES2 with PBKDF2-HMAC-SHA256, the iteration count read from the PEM, 600,000 for keys written now
  (`PEM_PBKDF2_ITERATIONS`), at most 10,000,000 accepted (`PEM_PBKDF2_MAX_ITERATIONS`). Both backends call
  `hashlib.pbkdf2_hmac()`, so they cost the same. Measured: 0.20 s per derivation, 0.21 s per PEM load with a wrong or
  right passphrase, under 1 ms without passphrase (pycryptodome refuses an encrypted PEM before any derivation).
  Legacy PEMs (PBKDF2-HMAC-SHA1, 1,000 iterations) are cheap; a PEM at the maximum count costs about 3.4 s per
  attempt.
- `src/wacryptolib/cryptainer/_decryptor.py`: `decrypt_payload()` walks the layers through
  `_decrypt_single_payload_cipher_layer()`, `_iter_decrypted_keys_through_multiple_layers()`,
  `_iter_decrypted_keys_through_single_layer()` and `_decrypt_shared_secret_key()`, down to
  `_decrypt_with_asymmetric_cipher()`, which calls `get_trustee_proxy()` (`_base.py:235`) and
  `decrypt_with_private_key()` for each key ciphertext. `get_trustee_proxy()` builds a new `TrusteeApi` or
  `ReadonlyTrusteeApi` for local keyfactory and authenticator trustees, and a `JsonRpcProxy` for remote ones.
  Common passphrases (`None` key of the passphrase mapper) are added for local trustees, never sent to remote ones.
- A `KeyLoadingError` becomes, in `_decrypt_with_asymmetric_cipher()`, an ASYMMETRIC_DECRYPTION_ERROR entry
  "Could not load private key <algo>/<uid> (missing passphrase?...)". Measured: a payload layer needing 2 shards under
  one key, with wrong passphrases, gives two such entries, then a shared secret failure entry.
- Server side: `waserver` exposes `SQL_TRUSTEE_API = SqlTrusteeApi(keystore=SqlKeystore())`, one object for the whole
  process. Its `decrypt_with_private_key()` drops the passphrases before calling the base class, and its
  `request_decryption_authorization()` ignores them. One `decrypt_with_private_key` RPC carries one cipherdict.
- `CryptainerDecryptor` objects can be reused and called from several threads (`CryptainerStorage` decrypts through
  `decrypt_payload_from_cryptainer()`, which builds a decryptor per call, but integrators may keep one).

## Goals / Non-Goals

**Goals:**
- At most P derivations per distinct key and decryption call, where P is the number of distinct passphrases tried.
- No unlocked key reachable from the library once the call is over, also after an exception.
- Bounded CPU per request for trustee services, decided before any key access.

**Non-Goals:**
- Caching for remote trustees on the client side: the client never holds their keys.
- Changing the order in which key ciphertexts are tried, or the report entries of successful decryptions.

## Decisions

### D1. The cache: a small object, owned by one call

`trustee.py` gets `UnlockedKeyCache`, a mapping from `(keychain_uid, key_algo)` to either an unlocked key object or a
failure record holding the tuple of passphrases that failed. It has `clear()` and is a context manager whose exit
clears it. It holds the keys of one keystore only, so the key needs no keystore identity.

`TrusteeApi.__init__(keystore, *, unlocked_key_cache=None, max_passphrase_count=DEFAULT_MAX_PASSPHRASE_COUNT)`. Without
a cache, `decrypt_with_private_key()` unlocks as today. With one, `_decrypt_private_key_pem_with_passphrases()` looks it
up before fetching the PEM, and stores its result. The docstring says that a cache is for one call, and that a
long-lived trustee object must not get one.

Alternatives:
- A memo on every `TrusteeApi` object. Rejected: `SQL_TRUSTEE_API` lives as long as the server, and is shared by its
  threads. Plaintext keys would stay in server memory, which the decision forbids.
- A cache on the `CryptainerDecryptor` object. Rejected: a decryptor can be reused for many cryptainers, or by several
  threads, so the scope would not be one call.
- A `functools.lru_cache` on `load_asymmetric_key_from_pem_bytestring()`. Rejected: process-wide plaintext keys.
- A `contextvars.ContextVar` set by `decrypt_payload()`. Rejected: implicit, and harder to test than an argument.
- An extra keyword argument of `decrypt_with_private_key()`. Rejected: that method is the remote API. `JsonRpcProxy`
  would send the argument over the network, and `SqlTrusteeApi` overrides the method with a fixed signature.

### D2. The scope: one `decrypt_payload()` call, one cache per trustee

`decrypt_payload()` creates `unlocked_key_caches = {}` (trustee id to `UnlockedKeyCache`) and runs its body in
`try`/`finally`. The `finally` clears each cache, then the dict. Clearing matters, not only dropping the variable: an
exception propagated to the caller keeps the frames of the call, and their local variables, alive.

The dict is passed down as an argument, like `operation_report`, to `_decrypt_single_payload_cipher_layer()`,
`_iter_decrypted_keys_through_multiple_layers()`, `_iter_decrypted_keys_through_single_layer()`,
`_decrypt_shared_secret_key()` and `_decrypt_with_asymmetric_cipher()`. The generators are all consumed inside
`decrypt_payload()`, so the `finally` runs after the last key use.

`_decrypt_with_asymmetric_cipher()` takes `unlocked_key_caches.setdefault(trustee_id, UnlockedKeyCache())` for local
keyfactory and authenticator trustees, and passes it to `get_trustee_proxy(trustee, keystore_pool,
unlocked_key_cache=...)`. Keying by trustee id keeps apart two authenticators holding keys of the same keychain uid
and algo. `get_trustee_proxy()` ignores the argument for JSON-RPC trustees.

The signature checks (`_verify_payload_signature()`) use public keys and are unchanged.
`request_decryption_authorizations()` (`_authorization.py`) passes no cache: it is a separate call, covered by D4.

### D3. What is cached, and how errors stay the same

- A successful unlock stores the key object. It is used for any later passphrase list, since the key is the same.
- A failed unlock (`KeyLoadingError` after all passphrases) stores the tuple of distinct passphrases tried. A later
  lookup with the same tuple raises a new `KeyLoadingError` with the same message (key uid, algo, number of
  passphrases given), without any attempt. With another tuple, for instance after the caller changed its mapper, the
  key is tried again with the new list.
- `KeyDoesNotExist` and `AlgorithmNotSupported` are not cached: they cost no derivation.
- `_check_keypair_authorization()` still runs for each key ciphertext, before the cache lookup, so that a subclass
  whose authorization expires keeps refusing.

The report keeps one "Could not load private key" entry per key ciphertext, with today's text. Only the exception
objects differ, which the report holds without traceback (`_strip_exception_tracebacks()`).

Duplicate passphrases are removed, keeping order (`dict.fromkeys()`), before the attempts. The message keeps the
number of passphrases given, as today.

Alternative: cache only successes. Rejected: with wrong passphrases, the cost stays N×P, which is the case where a user
retries most.

### D4. Within one trustee request

`request_decryption_authorization()` uses the object's cache if it has one, else a local `UnlockedKeyCache` cleared in a
`finally` at the end of the call. Duplicate keypair identifiers of one request are unlocked once. For a server, one
call is one RPC request, so nothing survives the request. `decrypt_with_private_key()` without a cache unlocks one key
for one cipherdict, so it needs no local cache.

### D5. The passphrase bound

`DEFAULT_MAX_PASSPHRASE_COUNT = 10`, in `trustee.py`. A new `_check_passphrases(passphrases)` method, called first in
`decrypt_with_private_key()` (after `_normalize_algo()`, before the authorization check) and in
`request_decryption_authorization()` (before its loop):

- `None` becomes `[]`. Anything else than a list or tuple of str or bytes raises `ValidationError`. This replaces the
  two `assert`s.
- More than `max_passphrase_count` entries raise `TooManyPassphrasesError` (new, in `exceptions.py`, a
  `ValidationError`), "Too many passphrases (N), at most M are accepted per request". Duplicates count, since the
  bound is on the request size.

Why 10: each passphrase costs about 0.2 s of PBKDF2 per key on a desktop core, several times more on a small server or
a single-board computer. Ten passphrases cap a request at about 2 s per key there, and an authorization request at
about 2 s per listed keypair. Legitimate callers send few: a remote trustee only receives the passphrases listed under
its own trustee id, never the common ones, and a key owner has one passphrase, plus a few variants if unsure.

`get_trustee_proxy()` builds local keyfactory and authenticator proxies with `max_passphrase_count=None`: the caller
holds these keys and pays the cost, and the cache already reduces it to P per key. So the CLI's repeated
`--passphrase` and `WA_PASSPHRASE` keep working.

The status slug mapper of `jsonrpc_client.py` gathers the new class automatically. A client of this version gets
`TooManyPassphrasesError`; an older client gets the closest class it knows, `ValidationError`.

Alternatives: a bound on the CLI and decryptor too (rejected: it breaks local use without any protection gain); a time
budget per request (rejected: harder to test, and the PEM iteration count already bounds one attempt).

### D6. Reporting a remote refusal

`_decrypt_with_asymmetric_cipher()` catches `TooManyPassphrasesError` before the generic `trustee_failure_errors`, and
adds an ASYMMETRIC_DECRYPTION_ERROR entry "Trustee <id> refused the request: too many passphrases (<n> given)". The
decryption goes on, as for other trustee failures. An older client already reports it through the generic "Trustee
<id> failed decrypting key" entry.

## Risks / Trade-offs

- [An integrator builds a long-lived `TrusteeApi` with a cache] → The argument is keyword-only, documented as
  one call only, and nothing in this library does it.
- [Unlocked keys are only dereferenced, not wiped] → Python offers nothing better. Keys live a few seconds longer than
  today, for one call, which the maintainer accepted. Records are reasonable-sized and decrypted on big machines, so
  holding a few key objects during a call costs nothing.
- [A third-party server calls `TrusteeApi` with more than 10 passphrases] → It raises the limit, or disables it, at
  construction. The CHANGELOG entry is marked BREAKING.
- [`waserver` drops passphrases before the base class checks them] → It derives nothing from them, so the bound is not
  needed there. Adding the same check to its views is left to that repository.
- [A failure record holds passphrases during the call] → They are already in the caller's mapper, and the record is
  cleared with the cache.

## Migration Plan

No format change. Callers of `decrypt_payload_from_cryptainer()`, `CryptainerStorage` and the CLI change nothing.
Services exposing `TrusteeApi` with longer passphrase lists pass `max_passphrase_count`. Rollback is reverting the
change.

## Implementation notes

- Task 2.2 places the cache lookup in `_decrypt_private_key_pem_with_passphrases()`, but that method receives the PEM
  already fetched by its callers. The lookup, the PEM fetch, the unlock and the store therefore live in a new helper,
  `TrusteeApi._get_unlocked_private_key()`, called by `decrypt_with_private_key()` and by the authorization loop, so
  that a hit fetches nothing; `_decrypt_private_key_pem_with_passphrases()` only removes duplicate passphrases. The
  authorization check stays before the lookup in `decrypt_with_private_key()`.
- The loop of `request_decryption_authorization()` moved into `_request_decryption_authorization()`, so that the
  local cache is cleared in one `finally`; `CryptainerDecryptor.decrypt_payload()` likewise delegates its former body
  to `_decrypt_payload()`, run in the `try`/`finally` that clears the caches.
- `max_passphrase_count` is validated at construction: `None` or an int (not a bool) of 0 or more, else `ValueError`.
  0 is accepted and refuses any passphrase, which a service holding only unprotected keys may want.
- `_check_passphrases()` accepts tuples as well as lists, since the former code converted tuples given by callers, and
  returns a list; `None` gives an empty list, as before.
- The test of task 3.4 identifies the shared secret failure entry by its message ("Shared secret failure! 2 valid
  shard..."), the entry type being shared with other errors.
- The test of task 3.6 simulates the remote trustee by patching `JsonRpcProxy.__getattr__`, as other tests of
  remote trustees do, rather than with a JSON-RPC server.
- Measurement of task 4.2 (scratch script, pycryptodome backend, Windows): 4 key loads, 3 derivations, 0.71 s.
