# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

"""Limits checked before encrypting with a cryptoconf: the nesting of its key cipher layers, and the total size of
the key ciphertexts it would give, so that untrusted cryptoconfs can't make an encryption arbitrarily long or large.

Decryption and the reading of cryptainers are not limited by these checks."""

from typing import Optional

from wacryptolib.cryptainer import SHARED_SECRET_ALGO_MARKER, KEY_CIPHERTEXT_FORMAT_CBOR, KEY_CIPHERTEXT_FORMATS, \
    check_cryptoconf_fits_cryptainer_file_format
from wacryptolib.exceptions import SchemaValidationError
from wacryptolib.utilities import dump_to_cbor_bytes, dump_to_json_bytes

#: Default maximum level of the key cipher layer lists of a cryptoconf, as in the other encryptors (see
#: `get_key_cipher_nesting_depth()`); it is only the default of the `max_key_cipher_nesting_depth` arguments.
DEFAULT_MAX_KEY_CIPHER_NESTING_DEPTH = 8

#: Default maximum total size, in bytes, of the key ciphertexts of a cryptainer (see
#: `estimate_total_key_ciphertext_size()`); it is only the default of the `max_total_key_ciphertext_size` arguments.
DEFAULT_MAX_TOTAL_KEY_CIPHERTEXT_SIZE = 4 * 1024**2

# Sizes used by the estimate, in bytes: RSA_OAEP cuts its input in chunks of RSA_OAEP_CHUNK_SIZE bytes, each giving a
# chunk of the modulus size (here RSA-4096); the KEMs give an encapsulation of fixed size and an AEAD ciphertext
ESTIMATED_RSA_MODULUS_SIZE = 512
_RSA_OAEP_CHUNK_SIZE = 60  # Same value as wacryptolib.cipher.RSA_OAEP_CHUNKS_SIZE
_AEAD_TAG_SIZE = 16
_SHAMIR_CHUNK_SIZE = 16
_KEM_CIPHERTEXT_SIZES = dict(ECIES_X25519=32, ML_KEM_768=1088)

# Byte lengths of the fields of the symmetric keys generated for each cipher algo (see wacryptolib.keygen)
_SYMKEY_FIELD_SIZES = dict(
    AES_CBC=dict(key=32, iv=16),
    AES_EAX=dict(key=32, nonce=16),
    CHACHA20_POLY1305=dict(key=32, nonce=12),
)

_DUMPERS = {"json": dump_to_json_bytes, KEY_CIPHERTEXT_FORMAT_CBOR: dump_to_cbor_bytes}


def _check_limit_argument(value, name: str) -> Optional[int]:
    """Return a limit argument if it is a strictly positive int or None, else raise ValueError."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:  # Not an assert (python -O)
        raise ValueError("%s must be a strictly positive integer or None, not %r" % (name, value))
    return value


def check_max_key_cipher_nesting_depth(value) -> Optional[int]:
    """Return a `max_key_cipher_nesting_depth` argument, refusing with ValueError what isn't a strictly positive int
    (bool excluded) nor None."""
    return _check_limit_argument(value, "max_key_cipher_nesting_depth")


def check_max_total_key_ciphertext_size(value) -> Optional[int]:
    """Return a `max_total_key_ciphertext_size` argument, refusing with ValueError what isn't a strictly positive int
    (bool excluded) nor None."""
    return _check_limit_argument(value, "max_total_key_ciphertext_size")


def _iter_key_cipher_layer_lists(cryptoconf: dict):
    """Yield (level, key_cipher_layers) for every key cipher layer list of a validated cryptoconf or cryptainer, the
    lists of the payload cipher layers being at level 1, the list of a symmetric key layer or of a shard one level
    deeper than the list holding that layer. Iterative, so whatever the nesting."""
    pending_lists = [(1, payload_cipher_layer["key_cipher_layers"]) for payload_cipher_layer in cryptoconf["payload_cipher_layers"]]
    while pending_lists:
        level, key_cipher_layers = pending_lists.pop()
        yield level, key_cipher_layers
        for key_cipher_layer in key_cipher_layers:
            if key_cipher_layer["key_cipher_algo"] == SHARED_SECRET_ALGO_MARKER:
                pending_lists.extend(
                    (level + 1, shard["key_cipher_layers"]) for shard in key_cipher_layer["key_shared_secret_shards"]
                )
            elif "key_cipher_layers" in key_cipher_layer:  # Symmetric key layer
                pending_lists.append((level + 1, key_cipher_layer["key_cipher_layers"]))


def get_key_cipher_nesting_depth(cryptoconf: dict) -> int:
    """Return the level of the deepest key cipher layer list of a validated cryptoconf.

    The key cipher layer lists of the payload cipher layers are at level 1; the list of a symmetric key layer, and the
    list of each shard of a shared secret layer, are one level deeper than the list holding that layer. Asymmetric
    layers, and layers chained in one list, add no level. This is the count of the other encryptors (C, Rust, Go,
    MicroPython)."""
    return max(level for level, _key_cipher_layers in _iter_key_cipher_layer_lists(cryptoconf))


def check_cryptoconf_key_cipher_nesting_depth(
    cryptoconf: dict, max_key_cipher_nesting_depth: Optional[int] = DEFAULT_MAX_KEY_CIPHER_NESTING_DEPTH
) -> None:
    """Refuse with SchemaValidationError a validated cryptoconf whose key cipher nesting depth (see
    `get_key_cipher_nesting_depth()`) exceeds `max_key_cipher_nesting_depth`, None meaning no limit."""
    max_key_cipher_nesting_depth = check_max_key_cipher_nesting_depth(max_key_cipher_nesting_depth)
    if max_key_cipher_nesting_depth is None:
        return
    depth = get_key_cipher_nesting_depth(cryptoconf)
    if depth > max_key_cipher_nesting_depth:
        raise SchemaValidationError(
            "Cryptoconf key cipher nesting depth %d exceeds the limit of %d (max_key_cipher_nesting_depth)"
            % (depth, max_key_cipher_nesting_depth)
        )


class _SizeLimitExceeded(Exception):
    """Raised by the estimator when its total exceeds the limit before a new layer"""


def _get_cbor_head_size(argument: int) -> int:
    """Size of the head of a WA-CBOR item (deterministic encoding, so with the shortest argument)."""
    if argument < 24:
        return 1
    if argument < 0x100:
        return 2
    if argument < 0x10000:
        return 3
    if argument < 0x100000000:
        return 5
    return 9


class _KeyCiphertextSizeEstimator:
    """Computes the serialized sizes of the structures that the flightbox core builds and encrypts, from byte
    lengths only; the fixed parts of these structures are measured with the real serializers."""

    def __init__(self, key_ciphertext_format: str, cryptainer_metadata, limit: Optional[int]):
        self._format = key_ciphertext_format
        self._dump = _DUMPERS[key_ciphertext_format]
        self._limit = limit
        self._fixed_sizes = {}  # Cache of the measured sizes, by structure
        self.total = 0  # Lower bound of the final total, growing up to it (see _add())
        self.is_complete = False  # Whether the walk went to its end, the total being then the final one
        self._empty_bytes_size = self._measure_item(b"")
        # The metadata is copied into the key struct of every asymmetric layer
        self._metadata_extra_size = self._measure_item(cryptainer_metadata) - self._measure_item(None)
        self._json_list_separator_size = len(self._dump([0, 0])) - len(self._dump([0])) - self._measure_item(0)

    def _measure_item(self, value) -> int:
        """Size of a value serialized as an item of an array (top-level scalars being refused by WA-CBOR)."""
        return len(self._dump([value])) - len(self._dump([]))

    def _get_fixed_size(self, key, template) -> int:
        fixed_size = self._fixed_sizes.get(key)
        if fixed_size is None:
            fixed_size = self._fixed_sizes[key] = len(self._dump(template))
        return fixed_size

    def _get_bytes_extra_size(self, length: int) -> int:
        """Size of a byte string of this length, minus that of an empty byte string."""
        if self._format == KEY_CIPHERTEXT_FORMAT_CBOR:
            return _get_cbor_head_size(length) - 1 + length
        return 4 * ((length + 2) // 3)  # Base64 with padding, inside the "$binary" wrapper

    def _get_list_extra_size(self, item_count: int, items_size: int) -> int:
        """Size of a list of items whose serialized sizes add up to `items_size`, minus that of an empty list."""
        if self._format == KEY_CIPHERTEXT_FORMAT_CBOR:
            return items_size + _get_cbor_head_size(item_count) - 1
        return items_size + self._json_list_separator_size * max(item_count - 1, 0)

    def _get_bytes_size(self, length: int) -> int:
        return self._empty_bytes_size + self._get_bytes_extra_size(length)

    def _get_dict_of_bytes_size(self, key, field_sizes: dict) -> int:
        """Size of a dict whose values are byte strings of these lengths."""
        fixed_size = self._get_fixed_size(key, {field_name: b"" for field_name in field_sizes})
        return fixed_size + sum(self._get_bytes_extra_size(length) for length in field_sizes.values())

    def _add(self, size: int):
        """Add a size to the lower bound of the total: the sizes added are those of the values present at a given
        time in the encryption (key ciphertexts, current values of the chains, shard ciphertexts), each of them being
        part of the final total; so that the walk can stop once the limit is exceeded (see _check_limit())."""
        self.total += size

    def _check_limit(self):
        """Stop the walk if the limit is exceeded; called before each layer, so that the walk does a bounded amount
        of work beyond the limit, and gives the final total when only its last layer exceeds it."""
        if self._limit is not None and self.total > self._limit:
            raise _SizeLimitExceeded()

    def _get_symkey_size(self, cipher_algo: str) -> int:
        return self._get_dict_of_bytes_size(("symkey", cipher_algo), _SYMKEY_FIELD_SIZES[cipher_algo])

    def estimate_cryptoconf(self, cryptoconf: dict):
        for payload_cipher_layer in cryptoconf["payload_cipher_layers"]:
            self._check_limit()
            symkey_size = self._get_symkey_size(payload_cipher_layer["payload_cipher_algo"])
            self._add(symkey_size)
            self._estimate_chain(symkey_size, payload_cipher_layer["key_cipher_layers"])
        self.is_complete = True

    def _estimate_chain(self, key_size: int, key_cipher_layers: list) -> int:
        """Return the size of the key ciphertext of a chain of key cipher layers, `key_size` being already added."""
        for key_cipher_layer in key_cipher_layers:
            key_size = self._estimate_layer(key_size, key_cipher_layer)
        return key_size

    def _estimate_layer(self, key_size: int, key_cipher_layer: dict) -> int:
        """Return the size of the serialized cipherdict of a key cipher layer, updating the total."""
        self._check_limit()
        key_cipher_algo = key_cipher_layer["key_cipher_algo"]

        if key_cipher_algo == SHARED_SECRET_ALGO_MARKER:
            shard_length = _SHAMIR_CHUNK_SIZE * (key_size // _SHAMIR_CHUNK_SIZE + 1)  # Padded secret
            self._add(-key_size)  # Replaced by its shards
            shard_ciphertext_sizes = []
            for shard_index, shard_conf in enumerate(key_cipher_layer["key_shared_secret_shards"], start=1):
                shard_size = self._get_fixed_size(("shard", shard_index), [shard_index, b""])
                shard_size += self._get_bytes_extra_size(shard_length)
                self._add(shard_size)
                shard_ciphertext_sizes.append(self._estimate_chain(shard_size, shard_conf["key_cipher_layers"]))
            cipherdict_size = self._get_fixed_size("shard_ciphertexts", {"shard_ciphertexts": []})
            cipherdict_size += self._get_list_extra_size(
                len(shard_ciphertext_sizes), sum(self._get_bytes_size(size) for size in shard_ciphertext_sizes)
            )
            self._add(cipherdict_size - sum(shard_ciphertext_sizes))
            return cipherdict_size

        if key_cipher_algo in _SYMKEY_FIELD_SIZES:  # Symmetric key layer, its sub-key having its own key ciphertext
            sub_symkey_size = self._get_symkey_size(key_cipher_algo)
            self._add(sub_symkey_size)
            self._estimate_chain(sub_symkey_size, key_cipher_layer["key_cipher_layers"])
            if key_cipher_algo == "AES_CBC":
                field_sizes = dict(ciphertext=16 * (key_size // 16 + 1))  # PKCS#7 padding
            else:
                field_sizes = dict(ciphertext=key_size, tag=_AEAD_TAG_SIZE)
            cipherdict_size = self._get_dict_of_bytes_size(("cipherdict", key_cipher_algo), field_sizes)

        else:  # Asymmetric layer, encrypting a key struct holding the key and the metadata
            key_struct_size = self._get_fixed_size("key_struct", dict(key_bytes=b"", cryptainer_metadata=None))
            key_struct_size += self._get_bytes_extra_size(key_size) + self._metadata_extra_size
            if key_cipher_algo == "RSA_OAEP":
                chunk_count = -(-key_struct_size // _RSA_OAEP_CHUNK_SIZE)
                cipherdict_size = self._get_fixed_size("RSA_OAEP", {"ciphertext_chunks": []})
                cipherdict_size += self._get_list_extra_size(
                    chunk_count, chunk_count * self._get_bytes_size(ESTIMATED_RSA_MODULUS_SIZE)
                )
            else:  # KEM, then AEAD
                field_sizes = dict(
                    kem_ciphertext=_KEM_CIPHERTEXT_SIZES[key_cipher_algo], ciphertext=key_struct_size + _AEAD_TAG_SIZE
                )
                cipherdict_size = self._get_dict_of_bytes_size(("cipherdict", key_cipher_algo), field_sizes)

        self._add(cipherdict_size - key_size)  # The cipherdict replaces the key in its chain
        return cipherdict_size


def estimate_total_key_ciphertext_size(
    cryptoconf: dict, *, key_ciphertext_format: str, cryptainer_metadata=None, limit: Optional[int] = None
) -> Optional[int]:
    """Estimate the total size, in bytes, of the key ciphertexts (the "key_ciphertext" fields of the payload cipher
    layers and of the symmetric key layers) of a cryptainer encrypted with a validated cryptoconf, in the given key
    ciphertext format ("json" or "cbor"), with the given (valid) metadata, which every asymmetric layer copies.

    No key is resolved and nothing is drawn: RSA_OAEP layers are assumed to use RSA keys of 4096 bits, which makes the
    estimate exact for these keys, an overestimate for smaller ones and an underestimate for larger ones.

    If `limit` is given, the walk stops once the total exceeds it, and may then return a partial total (a lower bound
    of the total, above the limit), so that the cost of this estimate is bounded by the limit whatever the
    cryptoconf."""
    return _run_estimator(
        cryptoconf, key_ciphertext_format=key_ciphertext_format, cryptainer_metadata=cryptainer_metadata, limit=limit
    ).total


def _run_estimator(cryptoconf, *, key_ciphertext_format, cryptainer_metadata, limit) -> _KeyCiphertextSizeEstimator:
    if key_ciphertext_format not in KEY_CIPHERTEXT_FORMATS:  # Not an assert (python -O)
        raise ValueError("Unknown key ciphertext format %r" % (key_ciphertext_format,))
    estimator = _KeyCiphertextSizeEstimator(key_ciphertext_format, cryptainer_metadata=cryptainer_metadata, limit=limit)
    try:
        estimator.estimate_cryptoconf(cryptoconf)
    except _SizeLimitExceeded:
        pass
    return estimator


def get_total_key_ciphertext_size(cryptainer: dict) -> int:
    """Return the total size, in bytes, of the key ciphertexts of a cryptainer (payload cipher layers and symmetric
    key layers, at any depth)."""
    total = 0
    for payload_cipher_layer in cryptainer["payload_cipher_layers"]:
        total += len(payload_cipher_layer["key_ciphertext"])
    for _level, key_cipher_layers in _iter_key_cipher_layer_lists(cryptainer):
        for key_cipher_layer in key_cipher_layers:
            if "key_ciphertext" in key_cipher_layer:  # Symmetric key layer
                total += len(key_cipher_layer["key_ciphertext"])
    return total


def _get_size_limit_error(size_description: str, max_total_key_ciphertext_size: int) -> SchemaValidationError:
    return SchemaValidationError(
        "Cryptoconf would give key ciphertexts of %s, above the limit of %d (max_total_key_ciphertext_size)"
        % (size_description, max_total_key_ciphertext_size)
    )


def check_total_key_ciphertext_size(cryptainer: dict, max_total_key_ciphertext_size: Optional[int]) -> None:
    """Refuse with SchemaValidationError a built cryptainer whose key ciphertexts exceed the limit, None meaning no
    limit; this catches RSA keys larger than those assumed by `estimate_total_key_ciphertext_size()`."""
    if max_total_key_ciphertext_size is None:
        return
    total = get_total_key_ciphertext_size(cryptainer)
    if total > max_total_key_ciphertext_size:
        raise _get_size_limit_error("%d bytes" % total, max_total_key_ciphertext_size)


def check_cryptoconf_encryption_limits(
    cryptoconf: dict,
    *,
    key_ciphertext_format: str,
    cryptainer_metadata=None,
    cryptainer_file_format: Optional[str] = None,
    max_key_cipher_nesting_depth: Optional[int] = DEFAULT_MAX_KEY_CIPHER_NESTING_DEPTH,
    max_total_key_ciphertext_size: Optional[int] = DEFAULT_MAX_TOTAL_KEY_CIPHERTEXT_SIZE,
) -> None:
    """Check, before any random draw or key resolution, that encrypting with a validated cryptoconf and valid metadata
    respects the limits: the key cipher nesting depth (see `get_key_cipher_nesting_depth()`), the nesting allowed by
    the cryptainer file format if given ("json" or "cbor", see `check_cryptoconf_fits_cryptainer_file_format()`), and
    the estimated total size of the key ciphertexts (see `estimate_total_key_ciphertext_size()`). None disables a
    limit.

    :raises SchemaValidationError: if a limit is exceeded
    :raises ValueError: if a limit argument is neither a strictly positive int nor None
    """
    max_key_cipher_nesting_depth = check_max_key_cipher_nesting_depth(max_key_cipher_nesting_depth)
    max_total_key_ciphertext_size = check_max_total_key_ciphertext_size(max_total_key_ciphertext_size)
    check_cryptoconf_key_cipher_nesting_depth(cryptoconf, max_key_cipher_nesting_depth)
    if cryptainer_file_format is not None:
        check_cryptoconf_fits_cryptainer_file_format(cryptoconf, cryptainer_file_format)
    if max_total_key_ciphertext_size is not None:
        estimator = _run_estimator(
            cryptoconf,
            key_ciphertext_format=key_ciphertext_format,
            cryptainer_metadata=cryptainer_metadata,
            limit=max_total_key_ciphertext_size,
        )
        if estimator.total > max_total_key_ciphertext_size:
            # If the walk stopped early, its total is only a lower bound, so only the limit is known to be exceeded
            size = estimator.total if estimator.is_complete else max_total_key_ciphertext_size
            raise _get_size_limit_error(
                "%s%d bytes (estimated for RSA keys of 4096 bits)" % ("" if estimator.is_complete else "more than ", size),
                max_total_key_ciphertext_size,
            )
