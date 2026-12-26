# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

from collections.abc import Sequence
import os
from typing import Optional

from wacryptolib.cryptainer import logger
from wacryptolib.jsonrpc_client import JsonRpcProxy, status_slugs_response_error_handler
from wacryptolib.keystore import KeystorePoolBase, InMemoryKeystorePool, FilesystemKeystore
from wacryptolib.trustee import TrusteeApi, ReadonlyTrusteeApi
from wacryptolib.utilities import DocumentFormat, normalize_recognized_extension, dump_to_json_bytes, \
    load_from_cbor_bytes, FLIGHTBOX_FILE_EXTENSION
from wacryptolib.utilities.document_utils import _load_from_strict_json_bytes


CRYPTAINER_SUFFIX = ".crypt"  # Legacy suffix of Extended JSON cryptainers, still read but no longer written
CRYPTAINER_JSON_SUFFIX = ".crypt.json"
CRYPTAINER_CBOR_SUFFIX = ".crypt.cbor"
FLIGHTBOX_FILE_SUFFIX = FLIGHTBOX_FILE_EXTENSION  # Single file holding a cryptainer and its ciphertext
CRYPTAINER_SUFFIXES = (
    CRYPTAINER_JSON_SUFFIX, CRYPTAINER_CBOR_SUFFIX, FLIGHTBOX_FILE_SUFFIX, CRYPTAINER_SUFFIX
)  # Legacy ".crypt" last, since it is a prefix of others
FLIGHTBOX_FILE_FORMAT = "flightbox"  # Cryptainer file format, besides the document formats "json" and "cbor"
CRYPTAINER_FILE_FORMATS = (DocumentFormat.JSON, DocumentFormat.CBOR, FLIGHTBOX_FILE_FORMAT)
CRYPTAINER_DATETIME_FORMAT = "%Y%m%d_%H%M%S"  # For use in cryptainer names and their records
CRYPTAINER_DATETIME_LENGTH = (
    15  # Important to lookup prefix of filename before matching it with CRYPTAINER_DATETIME_FORMAT
)
CRYPTAINER_TEMP_SUFFIX = "~"  # To name temporary, unfinalized, cryptainers
assert len(CRYPTAINER_TEMP_SUFFIX) == 1  # Because we use strip() with it here and there


class PAYLOAD_CIPHERTEXT_LOCATIONS:
    INLINE = "inline"  # Ciphertext is included in the json cryptainer
    OFFLOADED = "offloaded"  # Ciphertext is in a nearby binary file


# Shortcut helper, should NOT be modified
OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER = dict(ciphertext_location=PAYLOAD_CIPHERTEXT_LOCATIONS.OFFLOADED)

OFFLOADED_PAYLOAD_FILENAME_SUFFIX = ".payload"  # Added to the whole cryptainer filename

DEFAULT_DATA_CHUNK_SIZE = 1024**2  # E.g. when streaming a big payload through encryptors

DECRYPTED_FILE_SUFFIX = ".decrypted"  # To construct decrypted filename when no output filename is provided


_CRYPTAINER_FORMATS_BY_SUFFIX = {
    CRYPTAINER_JSON_SUFFIX: DocumentFormat.JSON,
    CRYPTAINER_CBOR_SUFFIX: DocumentFormat.CBOR,
    FLIGHTBOX_FILE_SUFFIX: FLIGHTBOX_FILE_FORMAT,
    CRYPTAINER_SUFFIX: DocumentFormat.JSON,  # Legacy cryptainers are always Extended JSON
}

_CRYPTAINER_SUFFIXES_BY_FORMAT = {
    DocumentFormat.JSON: CRYPTAINER_JSON_SUFFIX,
    DocumentFormat.CBOR: CRYPTAINER_CBOR_SUFFIX,
    FLIGHTBOX_FILE_FORMAT: FLIGHTBOX_FILE_SUFFIX,
}


def get_cryptainer_suffix(format: str) -> str:
    """Return the (lowercase) suffix of new cryptainers in the given cryptainer file format ("json", "cbor" or
    "flightbox")."""
    try:
        return _CRYPTAINER_SUFFIXES_BY_FORMAT[format]
    except KeyError:
        raise ValueError("Unknown cryptainer file format %r" % (format,)) from None


def get_cryptainer_document_format(cryptainer_file_format: str) -> str:
    """Return the document format of the cryptainer documents written in a cryptainer file format: WA-CBOR for
    flightbox files, else the format itself."""
    if cryptainer_file_format == FLIGHTBOX_FILE_FORMAT:
        return DocumentFormat.CBOR
    return cryptainer_file_format


def split_cryptainer_suffix(name) -> Optional[tuple]:
    """Split a cryptainer name into its basename and its cryptainer file format, or return None if it has no
    cryptainer suffix (`.crypt.json`, `.crypt.cbor`, `.flightbox` or legacy `.crypt`, matched in any letter case).

    A temporary name ending with "~" is split according to its final name. The basename keeps its spelling, e.g.
    "Clip.MP4.CRYPT.JSON~" gives ("Clip.MP4", "json"), and "Clip.MP4.FlightBox" gives ("Clip.MP4", "flightbox")."""
    name = os.fspath(name)
    if name.endswith(CRYPTAINER_TEMP_SUFFIX):
        name = name[: -len(CRYPTAINER_TEMP_SUFFIX)]
    normalized_name = normalize_recognized_extension(name)
    for suffix in CRYPTAINER_SUFFIXES:
        if normalized_name.endswith(suffix):
            return name[: -len(suffix)], _CRYPTAINER_FORMATS_BY_SUFFIX[suffix]
    return None


def get_cryptainer_file_format_from_filename(path) -> Optional[str]:
    """Return the cryptainer file format ("json", "cbor" or "flightbox") from the suffix of a filename (see
    `split_cryptainer_suffix()`), or None if it has no cryptainer suffix."""
    split_name = split_cryptainer_suffix(os.path.basename(os.fspath(path)))
    return split_name[1] if split_name else None


# FIXME get rid of this heavy global dependency? Make it lazy-loaded at least?
DUMMY_KEYSTORE_POOL = InMemoryKeystorePool()  # Common fallback storage with in-memory keys


class CRYPTAINER_TRUSTEE_TYPES:  # FIXME rename to CRYPTAINER_TRUSTEE_TYPE (singular)
    LOCAL_KEYFACTORY_TRUSTEE = "local_keyfactory"
    AUTHENTICATOR_TRUSTEE = "authenticator"
    JSONRPC_API_TRUSTEE = "jsonrpc_api"


# Shortcut helper, should NOT be modified
LOCAL_KEYFACTORY_TRUSTEE_MARKER = dict(trustee_type=CRYPTAINER_TRUSTEE_TYPES.LOCAL_KEYFACTORY_TRUSTEE)

class SIGNATURE_POLICIES:
    SKIP_SIGNING = "SKIP_SIGNING"
    ATTEMPT_SIGNING = "ATTEMPT_SIGNING"  # Fail silently if errors
    REQUIRE_SIGNING = "REQUIRE_SIGNING"


def get_payload_ciphertext_signatures(payload_cipher_layer: dict) -> list:
    """Return ciphertext signatures of a payload cipher layer, also supporting the legacy "payload_signatures" key
    of old cryptainers/cryptoconfs (never mutates the layer)."""
    if "payload_ciphertext_signatures" in payload_cipher_layer:
        return payload_cipher_layer["payload_ciphertext_signatures"]
    return payload_cipher_layer["payload_signatures"]


def get_key_ciphertext_format(cipher_layer: dict) -> str:
    """Return the document format declared for the "key_ciphertext" of a payload cipher layer or of a symmetric key
    cipher layer, i.e. the format of every structure serialized in its chain: "json" if the "key_ciphertext_format"
    field is absent, like in cryptainers of older encryptors."""
    return cipher_layer.get("key_ciphertext_format", DocumentFormat.JSON)


def load_key_structure_bytes(data: bytes, key_ciphertext_format: str):
    """Parse a structure serialized in a key ciphertext chain (symkey, key cipherdict, shard, key struct), strictly
    in the declared format: the format is never inferred from the bytes, since they may be forged.

    Extended JSON is read strictly, an object holding a key twice, or a bare NaN, Infinity or -Infinity constant,
    raising ExtendedJsonDecodingError, as a WA-CBOR map with a duplicate key raises WaCborDecodingError."""
    if key_ciphertext_format == DocumentFormat.CBOR:
        return load_from_cbor_bytes(data)
    if key_ciphertext_format == DocumentFormat.JSON:
        return _load_from_strict_json_bytes(data)
    raise ValueError("Unknown key ciphertext format %r" % (key_ciphertext_format,))


def get_revelation_request_data(key_ciphertext: bytes, key_ciphertext_format: str) -> bytes:
    """Return the data to send in a revelation request for the key ciphertext of an asymmetric key cipher layer: the
    Extended JSON serialization of its cipherdict, which deployed authenticators parse with load_from_json_bytes().

    This is the key ciphertext itself in "json" format, and its lossless transcoding from WA-CBOR in "cbor" format.
    The decryptor matches revelation responses to layers through these same bytes."""
    if key_ciphertext_format == DocumentFormat.JSON:
        return key_ciphertext
    return dump_to_json_bytes(load_key_structure_bytes(key_ciphertext, key_ciphertext_format=key_ciphertext_format))


def get_trustee_id(trustee_conf: dict) -> str:
    """Build opaque identifier unique for a given trustee."""
    trustee_type = trustee_conf.get("trustee_type", None)

    if trustee_type == CRYPTAINER_TRUSTEE_TYPES.LOCAL_KEYFACTORY_TRUSTEE:
        trustee_specifier = None  # Nothing to add for local keyfactory
    elif trustee_type == CRYPTAINER_TRUSTEE_TYPES.AUTHENTICATOR_TRUSTEE:
        trustee_specifier = str(trustee_conf["keystore_uid"])  # Ignore optional keystore_owner
    elif trustee_type == CRYPTAINER_TRUSTEE_TYPES.JSONRPC_API_TRUSTEE:
        trustee_specifier = trustee_conf["jsonrpc_url"]
    else:
        raise ValueError("Unrecognized key trustee %s" % str(trustee_conf))

    trustee_id = (trustee_type + "@" + trustee_specifier) if trustee_specifier else trustee_type
    return trustee_id


class CryptainerBase:
    """
    THIS CLASS IS PRIVATE API

    `keystore_pool` will be used to fetch local/imported trustees necessary to encryption/decryption operations.

    `passphrase_mapper` maps trustees IDs to lists (or tuples) of potential passphrases (str or bytes); a None key can
    be used to provide additional passphrases for all LOCAL and IMPORTED trustees, but these common passphrases are
    never sent to remote JSON-RPC trustees, which only get the passphrases listed under their own ID.
    The mapper is checked at construction, and again when read, so later additions by the caller are taken into account.
    """

    def __init__(self, keystore_pool: KeystorePoolBase = None, passphrase_mapper: Optional[dict] = None):
        # Without a pool, local keyfactory keys would only live in a process-wide memory pool, so the encryptor
        # refuses cryptoconfs which use them (see CryptainerEncryptor), instead of producing cryptainers which become
        # undecryptable once the process exits; pass DUMMY_KEYSTORE_POOL explicitly to accept that (e.g. in tests)
        self._uses_implicit_keystore_pool = not keystore_pool
        if not keystore_pool:
            logger.warning(
                "No key storage pool provided for %s instance, falling back to common InMemoryKeystorePool()",
                self.__class__.__name__,
            )
            keystore_pool = DUMMY_KEYSTORE_POOL
        assert isinstance(keystore_pool, KeystorePoolBase), keystore_pool
        self._keystore_pool = keystore_pool
        self._passphrase_mapper = {} if passphrase_mapper is None else passphrase_mapper
        for trustee_id in self._passphrase_mapper:
            self._get_passphrases(trustee_id)  # Fail early on invalid values

    def _get_passphrases(self, trustee_id) -> list:
        """Return a NEW list of the passphrases registered for this trustee ID (None for the common ones)."""
        passphrases = self._passphrase_mapper.get(trustee_id)
        if passphrases is None:
            return []
        # A single passphrase would be split into characters/ints, and bytearray into ints
        if isinstance(passphrases, (str, bytes, bytearray)) or not isinstance(passphrases, Sequence):
            raise ValueError(
                "Passphrases of trustee %r must be a list/tuple of passphrases, not %s"
                % (trustee_id, type(passphrases).__name__)
            )
        for passphrase in passphrases:
            if not isinstance(passphrase, (str, bytes)):
                raise ValueError(
                    "Passphrases of trustee %r must be str or bytes, not %s" % (trustee_id, type(passphrase).__name__)
                )
        return list(passphrases)


# FIXME make it a STATIC METHOD of CryptainerBase ?
def _get_cryptainer_inline_ciphertext_value(cryptainer):
    assert "payload_ciphertext_struct" in cryptainer, list(cryptainer.keys())
    payload_ciphertext_struct = cryptainer["payload_ciphertext_struct"]
    assert (
        payload_ciphertext_struct["ciphertext_location"] == PAYLOAD_CIPHERTEXT_LOCATIONS.INLINE
    ), payload_ciphertext_struct["ciphertext_location"]
    ciphertext_value = payload_ciphertext_struct["ciphertext_value"]
    assert isinstance(ciphertext_value, bytes), type(ciphertext_value)  # Always (no more "special markers")
    return ciphertext_value


def get_trustee_proxy(trustee: dict, keystore_pool: KeystorePoolBase, unlocked_key_cache=None):
    """
    Return an TrusteeApi subclass instance (or proxy) depending on the content of `trustee` dict.

    The trustee APIs of local keyfactories and authenticators accept any number of passphrases, since their keys
    belong to the caller, and get the `unlocked_key_cache` if any (see `UnlockedKeyCache`, for one call only, and for
    this trustee only); it is ignored for remote JSON-RPC trustees, which apply their own passphrase limit.
    """
    assert isinstance(trustee, dict), trustee

    trustee_type = trustee.get("trustee_type")  # Might be None  # FIXME why would it be None ???

    if trustee_type == CRYPTAINER_TRUSTEE_TYPES.LOCAL_KEYFACTORY_TRUSTEE:
        return TrusteeApi(
            keystore_pool.get_local_keyfactory(), unlocked_key_cache=unlocked_key_cache, max_passphrase_count=None
        )
    elif trustee_type == CRYPTAINER_TRUSTEE_TYPES.AUTHENTICATOR_TRUSTEE:
        keystore_uid = trustee["keystore_uid"]  # ID of authenticator is identical to that of its keystore
        readonly_keystore = keystore_pool.get_foreign_keystore(keystore_uid)
        assert not isinstance(readonly_keystore, FilesystemKeystore), readonly_keystore  # NOT writable for safety
        return ReadonlyTrusteeApi(readonly_keystore, unlocked_key_cache=unlocked_key_cache, max_passphrase_count=None)
    elif trustee_type == CRYPTAINER_TRUSTEE_TYPES.JSONRPC_API_TRUSTEE:
        return JsonRpcProxy(url=trustee["jsonrpc_url"], response_error_handler=status_slugs_response_error_handler)
    raise ValueError("Unrecognized trustee identifiers: %s" % str(trustee))

