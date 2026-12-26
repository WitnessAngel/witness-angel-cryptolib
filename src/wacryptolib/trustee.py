# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

import logging
import uuid
from typing import Optional, Sequence

from wacryptolib.cipher import decrypt_bytestring, SUPPORTED_ASYMMETRIC_CIPHER_ALGOS
from wacryptolib.exceptions import KeyDoesNotExist, AuthorizationError, KeyLoadingError, ValidationError, \
    AlgorithmNotSupported, DecryptionIntegrityError, TooManyPassphrasesError
from wacryptolib.keygen import load_asymmetric_key_from_pem_bytestring, SUPPORTED_ASYMMETRIC_KEY_ALGOS
from wacryptolib.keystore import KeystoreBase, generate_keypair_for_storage
from wacryptolib.signature import sign_message, SUPPORTED_SIGNATURE_ALGOS

logger = logging.getLogger(__name__)


MAX_PAYLOAD_LENGTH_FOR_SIGNATURE = 128  # Max 2*SHA512 length

# Each passphrase tried on a protected private key costs a key derivation (PBKDF2, about 0.2 s on a desktop core)
DEFAULT_MAX_PASSPHRASE_COUNT = 10


class UnlockedKeyCache:
    """
    Private keys unlocked by a trustee, and failed unlocks, during ONE call (e.g. one decryption of a cryptainer),
    so that each passphrase-protected key costs its key derivations only once in that call.

    Entries are keyed by (keychain_uid, key_algo), so a cache must only serve the keys of one keystore. A failure
    is recorded with the tuple of the distinct passphrases which were tried, and only served again for that same
    tuple. Clear it (or use it as a context manager, which clears it on exit) once the call is over: it must never
    outlive it, nor be given to a long-lived trustee object, since it holds plaintext private keys.
    """

    def __init__(self):
        self._entries = {}

    def __len__(self):
        return len(self._entries)

    def get_key(self, *, keychain_uid: uuid.UUID, key_algo: str):
        """Return the unlocked key object if any, else None."""
        entry = self._entries.get((keychain_uid, key_algo))
        if entry is not None and entry[0] == "key":
            return entry[1]
        return None

    def get_failure_message(self, *, keychain_uid: uuid.UUID, key_algo: str, passphrases: tuple) -> Optional[str]:
        """Return the message of a failed unlock with these exact passphrases, if any, else None."""
        entry = self._entries.get((keychain_uid, key_algo))
        if entry is not None and entry[0] == "failure" and entry[1] == passphrases:
            return entry[2]
        return None

    def store_key(self, *, keychain_uid: uuid.UUID, key_algo: str, key):
        self._entries[(keychain_uid, key_algo)] = ("key", key)

    def store_failure(self, *, keychain_uid: uuid.UUID, key_algo: str, passphrases: tuple, message: str):
        self._entries[(keychain_uid, key_algo)] = ("failure", passphrases, message)

    def clear(self):
        self._entries.clear()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.clear()


def check_key_struct_metadata(key_struct_bytes: bytes, cryptainer_metadata: Optional[dict]) -> Optional[dict]:
    """
    For trustees and authenticators answering decryption or revelation requests: parse a decrypted key struct (in
    Extended JSON or WA-CBOR), and check that the copy of the cryptainer metadata which the encryptor put into it
    equals `cryptainer_metadata`, the metadata sent along the request (the root metadata of the cryptainer), which
    nothing authenticates.

    The metadata to show to an owner who approves a decryption is the one returned, not the one of the request.
    It is only as trustworthy as the key struct: anyone holding the public key can build a new key struct with any
    metadata, and RSA_OAEP key structs can be spliced (see the flightbox encryptor specification, section 1.3).

    :return: the cryptainer metadata of the key struct
    :raises DecryptionIntegrityError: if the key struct is malformed, or holds other metadata
    """
    from wacryptolib.cryptainer import load_key_structure_bytes  # LAZY imports, wacryptolib.cryptainer imports us
    from wacryptolib.cryptainer._decryptor import _check_key_struct_sanity, _get_comparable_metadata_bytes
    from wacryptolib.utilities import DocumentFormat

    # Extended JSON key structs are objects with sorted keys, whereas WA-CBOR ones start with a map header byte
    key_ciphertext_format = DocumentFormat.JSON if key_struct_bytes[:1] == b"{" else DocumentFormat.CBOR
    try:
        key_struct = load_key_structure_bytes(key_struct_bytes, key_ciphertext_format=key_ciphertext_format)
        _check_key_struct_sanity(key_struct)
    except (ValueError, TypeError, ValidationError) as exc:
        raise DecryptionIntegrityError("Malformed key struct, its metadata can't be checked") from exc
    key_struct_metadata = key_struct["cryptainer_metadata"]
    key_struct_metadata_bytes = _get_comparable_metadata_bytes(key_struct_metadata)
    if key_struct_metadata_bytes is None or key_struct_metadata_bytes != _get_comparable_metadata_bytes(
        cryptainer_metadata
    ):
        raise DecryptionIntegrityError(
            "Cryptainer metadata of the request differs from the copy stored in the key struct, "
            "so it may have been tampered with"
        )
    return key_struct_metadata


def _normalize_algo(algo, supported_algos: list) -> str:
    """Return the uppercase form of an algo name received by a (remotely called) trustee method, or raise."""
    if not isinstance(algo, str) or algo.upper() not in supported_algos:  # SECURITY
        raise AlgorithmNotSupported("Unsupported algorithm %r" % str(algo)[:32])  # Truncated, in case of a huge value
    return algo.upper()


class TrusteeApi:  # TODO rename this?
    """
    This is the API meant to be exposed by trustee webservices, to allow end users to create safely encrypted cryptainers.

    Subclasses must add their own permission checking, especially so that no decryption with private keys can occur
    outside the scope of a well defined legal procedure.

    Each request accepts at most `max_passphrase_count` passphrases (10 by default), since each passphrase tried
    costs a key derivation per protected private key; the proxies of local keyfactories and authenticators built by
    `get_trustee_proxy()` have no such limit. Unlocked private keys are only kept in the `unlocked_key_cache` given at
    construction, which is meant for one call (e.g. one decryption of a cryptainer) and dropped at its end, and for
    the duration of one `request_decryption_authorization()` call; never longer.
    """

    # If True, decrypt_with_private_key() refuses (with DecryptionIntegrityError) a key struct whose cryptainer
    # metadata differs from the one of the request, so that the metadata seen by the trustee (e.g. a webservice
    # logging or approving requests) is the one stored along the key. Off by default, since local decryptions
    # check it themselves, and report a mismatch as METADATA_INTEGRITY_ERROR while still returning the payload.
    refuse_mismatching_cryptainer_metadata = False

    def __init__(
        self,
        keystore: KeystoreBase,
        *,
        unlocked_key_cache: Optional[UnlockedKeyCache] = None,
        max_passphrase_count: Optional[int] = DEFAULT_MAX_PASSPHRASE_COUNT,
    ):
        """
        :param keystore: the keystore holding the keys of this trustee
        :param unlocked_key_cache: optional cache of the private keys unlocked with passphrases, for ONE call only
            (e.g. the decryption of one cryptainer, see `UnlockedKeyCache`), so that each key is unlocked at most once
            in it; a long-lived trustee object, such as the one of a server, must NOT get one, since the cache holds
            plaintext private keys. Without it, keys are unlocked again for each request, except that the keypairs of
            one `request_decryption_authorization()` call are unlocked once each.
        :param max_passphrase_count: maximum number of passphrases accepted by `decrypt_with_private_key()` and
            `request_decryption_authorization()`, each one costing a key derivation per protected key; more raise
            TooManyPassphrasesError before any key is fetched. None disables the limit, as for the trustee proxies of
            local keyfactories and authenticators built by `get_trustee_proxy()`, whose keys belong to the caller.
        """
        if max_passphrase_count is not None and (
            isinstance(max_passphrase_count, bool)
            or not isinstance(max_passphrase_count, int)
            or max_passphrase_count < 0
        ):
            raise ValueError(
                "max_passphrase_count must be a non-negative integer or None, not %r" % (max_passphrase_count,)
            )
        self._keystore = keystore
        self._unlocked_key_cache = unlocked_key_cache
        self._max_passphrase_count = max_passphrase_count

    def _check_passphrases(self, passphrases) -> list:
        """Return the passphrases of a request as a list, or raise ValidationError if they are not a list or tuple of
        str or bytes, and TooManyPassphrasesError if there are more than the limit of this trustee (duplicates
        included, since the limit is on the request size)."""
        if passphrases is None:
            return []
        if not isinstance(passphrases, (list, tuple)) or not all(
            isinstance(passphrase, (str, bytes)) for passphrase in passphrases
        ):
            raise ValidationError("Passphrases must be a list of strings or bytes")  # Never quote them
        if self._max_passphrase_count is not None and len(passphrases) > self._max_passphrase_count:
            raise TooManyPassphrasesError(
                "Too many passphrases (%d), at most %d are accepted per request"
                % (len(passphrases), self._max_passphrase_count)
            )
        return list(passphrases)

    def _ensure_keypair_exists(self, keychain_uid: uuid.UUID, key_algo: str):
        """Create a keypair if it doesn't exist."""

        try:
            self._keystore.get_public_key(
                keychain_uid=keychain_uid, key_algo=key_algo
            )  # FIXME BUGGY, we might need PRIVATE KEY too, analyse this!
        except KeyDoesNotExist:
            pass
        else:
            return  # Ok the key is available!

        try:
            self._keystore.attach_free_keypair_to_uuid(keychain_uid=keychain_uid, key_algo=key_algo)
        except KeyDoesNotExist:
            generate_keypair_for_storage(
                key_algo=key_algo, keystore=self._keystore, keychain_uid=keychain_uid, passphrase=None
            )

    def fetch_public_key(self, *, keychain_uid: uuid.UUID, key_algo: str, must_exist: bool = False) -> bytes:
        """
        Return a public key in PEM format bytestring, that caller shall use to encrypt its own symmetric keys,
        or to check a signature.

        If `must_exist` is True, key is not autogenerated, and a KeyDoesNotExist might be raised.
        """
        try:
            key_algo = _normalize_algo(key_algo, SUPPORTED_ASYMMETRIC_KEY_ALGOS)
        except AlgorithmNotSupported:
            if not must_exist:
                raise  # Never autogenerate keys of unknown types
            # Unsupported here (e.g. an algo of a newer peer), so such a key can't exist: report it as missing
            raise KeyDoesNotExist("Public key %r/%s not found" % (str(key_algo)[:32], keychain_uid)) from None
        logger.debug("Trustee proxy: fetching public key %s/%s (must_exist=%s)", key_algo, keychain_uid, must_exist)
        if not must_exist:
            self._ensure_keypair_exists(keychain_uid=keychain_uid, key_algo=key_algo)
        return self._keystore.get_public_key(
            keychain_uid=keychain_uid, key_algo=key_algo
        )  # Let the exception flow if any

    def get_message_signature(self, *, message: bytes, keychain_uid: uuid.UUID, signature_algo: str) -> dict:
        """
        Return a signature structure corresponding to the provided key and signature types.
        """
        signature_algo = _normalize_algo(signature_algo, SUPPORTED_SIGNATURE_ALGOS)
        logger.debug("Trustee proxy: getting message signature using key %s/%s", signature_algo, keychain_uid)

        if len(message) > MAX_PAYLOAD_LENGTH_FOR_SIGNATURE:  # SECURITY
            raise ValidationError("Message too big for signing, only a hash should be sent")

        self._ensure_keypair_exists(keychain_uid=keychain_uid, key_algo=signature_algo)

        private_key_pem = self._keystore.get_private_key(keychain_uid=keychain_uid, key_algo=signature_algo)

        # This private key shall NOT be protected by a passphrase
        private_key = load_asymmetric_key_from_pem_bytestring(key_pem=private_key_pem, key_algo=signature_algo)

        signature_dict = sign_message(message=message, signature_algo=signature_algo, private_key=private_key)
        return signature_dict

    def _check_keypair_authorization(self, *, keychain_uid: uuid.UUID, key_algo: str):
        """raises a proper exception if authorization is not given yet to decrypt with this keypair."""
        return  # In this base implementation we always allow decryption!

    def _decrypt_private_key_pem_with_passphrases(
        self, *, private_key_pem: bytes, keychain_uid: uuid.UUID, key_algo: str, passphrases: Optional[list]
    ):
        """
        Attempt decryption of key without passphrase, then with each distinct provided passphrase, in order, and
        raise KeyLoadingError if all fail.
        """
        for passphrase in [None] + list(dict.fromkeys(passphrases)):  # Callers may give tuples, and duplicates
            try:
                key_obj = load_asymmetric_key_from_pem_bytestring(
                    key_pem=private_key_pem, key_algo=key_algo, passphrase=passphrase
                )
                return key_obj
            except KeyLoadingError:
                pass
        raise KeyLoadingError(
            "Could not decrypt private key %s of type %s (passphrases provided: %d)"
            % (keychain_uid, key_algo, len(passphrases))
        )

    def _get_unlocked_private_key(
        self,
        *,
        keychain_uid: uuid.UUID,
        key_algo: str,
        passphrases: list,
        unlocked_key_cache: Optional[UnlockedKeyCache],
    ):
        """
        Fetch and unlock a private key, through `unlocked_key_cache` if any: an unlocked key is served from it, and a
        failure with the same distinct passphrases raises the same KeyLoadingError again, both without fetching nor
        deriving anything. KeyDoesNotExist and AlgorithmNotSupported are not cached, since they cost no derivation.
        """
        distinct_passphrases = tuple(dict.fromkeys(passphrases))
        if unlocked_key_cache is not None:
            key_obj = unlocked_key_cache.get_key(keychain_uid=keychain_uid, key_algo=key_algo)
            if key_obj is not None:
                return key_obj
            failure_message = unlocked_key_cache.get_failure_message(
                keychain_uid=keychain_uid, key_algo=key_algo, passphrases=distinct_passphrases
            )
            if failure_message is not None:
                raise KeyLoadingError(failure_message)

        private_key_pem = self._keystore.get_private_key(keychain_uid=keychain_uid, key_algo=key_algo)
        try:
            key_obj = self._decrypt_private_key_pem_with_passphrases(
                private_key_pem=private_key_pem, keychain_uid=keychain_uid, key_algo=key_algo, passphrases=passphrases
            )
        except KeyLoadingError as exc:
            if unlocked_key_cache is not None:
                unlocked_key_cache.store_failure(
                    keychain_uid=keychain_uid, key_algo=key_algo, passphrases=distinct_passphrases, message=str(exc)
                )
            raise
        if unlocked_key_cache is not None:
            unlocked_key_cache.store_key(keychain_uid=keychain_uid, key_algo=key_algo, key=key_obj)
        return key_obj

    def request_decryption_authorization(
        self,
        keypair_identifiers: Sequence,
        request_message: str,
        passphrases: Optional[Sequence] = None,
        cryptainer_metadata: Optional[dict] = None,
    ) -> dict:
        """
        Send a list of keypairs for which decryption access is requested, with the reason why.

        If request is immediately denied, an exception is raised, else the status of the authorization process
        (process which might involve several steps, including live encounters) is returned.

        Each listed keypair is unlocked at most once per call, with the cache of this trustee if it has one, else
        with a cache dropped at the end of the call.

        :param keypair_identifiers: list of dicts with (keychain_uid, key_algo) indices to authorize
        :param request_message: user text explaining the reasons for the decryption (and the legal procedures involved)
        :param passphrases: optional list of passphrases to be tried on private keys (str or bytes), at most
            `max_passphrase_count` of them (10 by default, none for local proxies), else TooManyPassphrasesError is
            raised before any key is fetched
        :param cryptainer_metadata: metadata of the concerned cryptainer

        :return: a dict with at least a string field "response_message" detailing the status of the request.
        """
        passphrases = self._check_passphrases(passphrases)

        logger.debug(
            "Trustee proxy: requesting decryption authorization for %d keypairs (%d passphrases submitted)",
            len(keypair_identifiers),
            len(passphrases),
        )

        if not keypair_identifiers:
            raise ValueError("Keypair identifiers must not be empty, when requesting decryption authorization")

        if self._unlocked_key_cache is not None:
            return self._request_decryption_authorization(
                keypair_identifiers, passphrases=passphrases, unlocked_key_cache=self._unlocked_key_cache
            )
        local_unlocked_key_cache = UnlockedKeyCache()
        try:
            return self._request_decryption_authorization(
                keypair_identifiers, passphrases=passphrases, unlocked_key_cache=local_unlocked_key_cache
            )
        finally:
            local_unlocked_key_cache.clear()

    def _request_decryption_authorization(
        self, keypair_identifiers: Sequence, *, passphrases: list, unlocked_key_cache: UnlockedKeyCache
    ) -> dict:

        missing_private_key = []
        authorization_missing = []
        missing_passphrase = []
        accepted = []

        for keypair_identifier in keypair_identifiers:
            keychain_uid = keypair_identifier["keychain_uid"]
            try:
                key_algo = _normalize_algo(keypair_identifier["key_algo"], SUPPORTED_ASYMMETRIC_KEY_ALGOS)
            except AlgorithmNotSupported:  # Unsupported here (e.g. an algo of a newer peer), so no such key can exist
                missing_private_key.append(keypair_identifier)
                continue

            try:
                self._check_keypair_authorization(keychain_uid=keychain_uid, key_algo=key_algo)
            except AuthorizationError:
                authorization_missing.append(keypair_identifier)
                continue
            else:
                pass  # It's OK, at least we are authorized now

            try:
                res = self._get_unlocked_private_key(
                    keychain_uid=keychain_uid,
                    key_algo=key_algo,
                    passphrases=passphrases,
                    unlocked_key_cache=unlocked_key_cache,
                )
                assert res
            except KeyDoesNotExist:
                missing_private_key.append(keypair_identifier)
                continue
            except KeyLoadingError:
                missing_passphrase.append(keypair_identifier)
                continue
            except AlgorithmNotSupported:  # Key type unusable by this crypto backend (e.g. ML_KEM_768 on the fallback)
                missing_private_key.append(keypair_identifier)
                continue

            accepted.append(keypair_identifier)  # Check is OVER for this keypair!

        keypair_statuses = dict(
            missing_private_key=missing_private_key,
            authorization_missing=authorization_missing,
            missing_passphrase=missing_passphrase,
            accepted=accepted,
        )

        has_errors = len(accepted) < len(keypair_identifiers)
        assert sum(len(x) for x in keypair_statuses.values()) == len(keypair_identifiers), {k: len(v) for k, v in keypair_statuses.items()}

        return dict(
            response_message="Decryption request denied" if has_errors else "Decryption request accepted",
            has_errors=has_errors,
            keypair_statuses=keypair_statuses,
        )  # TODO localize (i18n) string field someday!

    def decrypt_with_private_key(
        self,
        *,
        keychain_uid: uuid.UUID,
        cipher_algo: str,
        cipherdict: dict,
        passphrases: Optional[list] = None,
        cryptainer_metadata: Optional[dict] = None
    ) -> bytes:
        """
        Return the message (probably a symmetric key) decrypted with the corresponding key,
        as bytestring. Here again passphrases and cryptainer_metadata can be provided.

        Raises if key existence, authorization (AuthorizationError, see `_check_keypair_authorization()`) or
        passphrase errors occur, and with DecryptionIntegrityError if `refuse_mismatching_cryptainer_metadata` is
        set and the decrypted key struct holds other metadata than `cryptainer_metadata` (see
        `check_key_struct_metadata()`).

        Passphrases (str or bytes) are tried on a protected private key, after an attempt without any. More than
        `max_passphrase_count` of them (10 by default, none for local proxies) raise TooManyPassphrasesError before
        any key is fetched. With the `unlocked_key_cache` of this trustee, the key is unlocked once for all the calls
        sharing that cache, the authorization being still checked at each call.
        """
        cipher_algo = _normalize_algo(cipher_algo, SUPPORTED_ASYMMETRIC_CIPHER_ALGOS)
        passphrases = self._check_passphrases(passphrases)

        # Same gate as request_decryption_authorization(), checked before any private key is loaded
        self._check_keypair_authorization(keychain_uid=keychain_uid, key_algo=cipher_algo)

        logger.debug(
            "Trustee proxy: decrypting cipherdict with private key %s/%s (%d passphrases submitted)",
            cipher_algo,
            keychain_uid,
            len(passphrases),
        )

        private_key = self._get_unlocked_private_key(
            keychain_uid=keychain_uid,
            key_algo=cipher_algo,
            passphrases=passphrases,
            unlocked_key_cache=self._unlocked_key_cache,
        )

        # We expect a well-formed JSON structure in key_struct_bytes, to possibly check its metadata
        key_struct_bytes = decrypt_bytestring(
            cipherdict=cipherdict, cipher_algo=cipher_algo, key_dict=dict(key=private_key)
        )
        assert isinstance(key_struct_bytes, bytes), type(key_struct_bytes)
        if self.refuse_mismatching_cryptainer_metadata:
            check_key_struct_metadata(key_struct_bytes, cryptainer_metadata=cryptainer_metadata)
        return key_struct_bytes


class ReadonlyTrusteeApi(TrusteeApi):
    """
    Alternative Trustee API which relies on a fixed set of keys (e.g. imported from a key-device).

    This version never generates keys by itself, whatever the values of method parameters like `must_exist`.
    """

    def _ensure_keypair_exists(self, keychain_uid: uuid.UUID, key_algo: str):
        try:
            self._keystore.get_public_key(keychain_uid=keychain_uid, key_algo=key_algo)
        except KeyDoesNotExist:
            # Just tweak the error message here
            raise KeyDoesNotExist("Keypair %s/%s not found in readonly trustee api" % (key_algo, keychain_uid))
